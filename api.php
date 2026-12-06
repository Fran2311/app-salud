<?php
declare(strict_types=1);
require __DIR__ . '/config.php';

session_set_cookie_params(['httponly' => true, 'samesite' => 'Lax']);
session_start();
header('Content-Type: application/json; charset=utf-8');

function salida($datos, int $codigo = 200): void {
    http_response_code($codigo);
    echo json_encode($datos, JSON_UNESCAPED_UNICODE);
    exit;
}
function fallo(string $mensaje, int $codigo = 400): void {
    salida(['error' => $mensaje], $codigo);
}

$cuerpo = [];
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $cuerpo = json_decode(file_get_contents('php://input'), true) ?: [];
}
$accion = $_GET['accion'] ?? ($cuerpo['accion'] ?? '');
$in = $cuerpo + $_GET;

function texto(array $in, string $k, int $max = 255): string {
    return mb_substr(trim((string)($in[$k] ?? '')), 0, $max);
}
function numero(array $in, string $k, float $min, float $max, string $etiqueta): float {
    $v = $in[$k] ?? null;
    if (!is_numeric($v) || $v < $min || $v > $max) {
        fallo("$etiqueta debe estar entre $min y $max.");
    }
    return (float)$v;
}
function fechaValida(string $f): bool {
    $d = DateTime::createFromFormat('Y-m-d', $f);
    return $d && $d->format('Y-m-d') === $f;
}

// ---------- Listas para las encuestas ----------
const ENFERMEDADES = ['Asma', 'Diabetes tipo 1', 'Hipertensión', 'Epilepsia', 'Anemia', 'Cardiopatía', 'Otra'];
const TERAPIAS = ['Ninguna', 'Psicología', 'Psiquiatría', 'Grupo de apoyo', 'Terapia familiar', 'Actividades recreativas', 'Otra'];
const AUTOCUIDADO = ['Dormir bien', 'Comer sin prisas', 'Hacer algo que le guste', 'Salir al aire libre', 'Respirar profundo', 'Hablar con alguien de confianza', 'Pedir ayuda si lo necesita'];

// Número opcional: si el campo llega vacío devuelve null.
function opcional(array $in, string $k, float $min, float $max, string $etiqueta): ?float {
    if (!isset($in[$k]) || $in[$k] === '' || $in[$k] === null) return null;
    return numero($in, $k, $min, $max, $etiqueta);
}
// Casillas marcadas: solo se aceptan valores de la lista permitida y se guardan separados por comas.
function valoresSet(array $in, string $k, array $permitidos): ?string {
    $v = $in[$k] ?? [];
    if (is_string($v)) $v = explode(',', $v);
    if (!is_array($v)) return null;
    $ok = array_values(array_unique(array_filter($v, fn($x) => is_string($x) && in_array($x, $permitidos, true))));
    return $ok ? implode(',', $ok) : null;
}

function usuarioActual(): int {
    if (empty($_SESSION['id_usuario'])) fallo('Debe iniciar sesión.', 401);
    return (int)$_SESSION['id_usuario'];
}
// Verifica que el niño pertenezca a la cuenta con sesión iniciada.
function ninoPropio(array $in): int {
    $uid = usuarioActual();
    $id = (int)($in['id_nino'] ?? 0);
    $st = db()->prepare('SELECT id_nino FROM ninos WHERE id_nino = ? AND id_usuario = ?');
    $st->execute([$id, $uid]);
    if (!$st->fetch()) fallo('Niño no encontrado.', 404);
    return $id;
}

try {
    switch ($accion) {

    // ---------- Cuenta ----------
    case 'registro':
        $nombre = texto($in, 'nombre', 100);
        $correo = strtolower(texto($in, 'correo', 150));
        $clave  = (string)($in['contrasena'] ?? '');
        if ($nombre === '') fallo('Escriba su nombre.');
        if (!filter_var($correo, FILTER_VALIDATE_EMAIL)) fallo('Correo no válido.');
        if (strlen($clave) < 8) fallo('La contraseña debe tener al menos 8 caracteres.');
        $st = db()->prepare('SELECT 1 FROM usuarios WHERE correo = ?');
        $st->execute([$correo]);
        if ($st->fetch()) fallo('Ya existe una cuenta con ese correo.', 409);
        $st = db()->prepare('INSERT INTO usuarios (nombre, correo, contrasena) VALUES (?,?,?)');
        $st->execute([$nombre, $correo, password_hash($clave, PASSWORD_DEFAULT)]);
        $nuevo = (int)db()->lastInsertId();
        if ($nuevo <= 0) {
            db()->prepare('DELETE FROM usuarios WHERE id_usuario = 0 AND correo = ?')->execute([$correo]);
            fallo('La tabla usuarios no tiene AUTO_INCREMENT. Vuelva a importar el archivo .sql corregido.', 500);
        }
        session_regenerate_id(true);
        $_SESSION['id_usuario'] = $nuevo;
        salida(['usuario' => ['nombre' => $nombre, 'correo' => $correo]]);

    case 'login':
        $correo = strtolower(texto($in, 'correo', 150));
        $st = db()->prepare('SELECT id_usuario, nombre, correo, contrasena FROM usuarios WHERE correo = ?');
        $st->execute([$correo]);
        $u = $st->fetch();
        if (!$u || !password_verify((string)($in['contrasena'] ?? ''), $u['contrasena'])) {
            fallo('Correo o contraseña incorrectos.', 401);
        }
        if ((int)$u['id_usuario'] <= 0) {
            fallo('Esta cuenta tiene un id no válido (0). Vuelva a importar el archivo .sql corregido y cree la cuenta de nuevo.', 500);
        }
        session_regenerate_id(true);
        $_SESSION['id_usuario'] = (int)$u['id_usuario'];
        salida(['usuario' => ['nombre' => $u['nombre'], 'correo' => $u['correo']]]);

    case 'logout':
        $_SESSION = [];
        session_destroy();
        salida(['ok' => true]);

    case 'sesion':
        if (empty($_SESSION['id_usuario'])) salida(['usuario' => null]);
        $st = db()->prepare('SELECT nombre, correo FROM usuarios WHERE id_usuario = ?');
        $st->execute([$_SESSION['id_usuario']]);
        salida(['usuario' => $st->fetch() ?: null]);

    // ---------- Niños ----------
    case 'ninos':
        $st = db()->prepare(
            'SELECT n.id_nino, n.nombre, n.fecha_nacimiento, n.sexo, n.alergias, n.observaciones,
                    TIMESTAMPDIFF(YEAR, n.fecha_nacimiento, CURDATE()) AS edad,
                    (SELECT s.imc FROM signos_vitales s WHERE s.id_nino = n.id_nino
                     ORDER BY s.fecha_registro DESC, s.id_signo DESC LIMIT 1) AS ultimo_imc
             FROM ninos n WHERE n.id_usuario = ? ORDER BY n.nombre'
        );
        $st->execute([usuarioActual()]);
        salida(['ninos' => $st->fetchAll()]);

    case 'nino_guardar':
        $uid = usuarioActual();
        $nombre = texto($in, 'nombre', 100);
        $nac = texto($in, 'fecha_nacimiento', 10);
        $sexo = texto($in, 'sexo', 1);
        if ($nombre === '') fallo('Escriba el nombre del niño.');
        if (!fechaValida($nac) || $nac > date('Y-m-d') || $nac < date('Y-m-d', strtotime('-19 years'))) {
            fallo('Fecha de nacimiento no válida.');
        }
        if (!in_array($sexo, ['F', 'M'], true)) fallo('Seleccione el sexo.');
        $alergias = texto($in, 'alergias', 255) ?: null;
        $obs = texto($in, 'observaciones', 2000) ?: null;
        $id = (int)($in['id_nino'] ?? 0);
        if ($id > 0) {
            $st = db()->prepare('UPDATE ninos SET nombre=?, fecha_nacimiento=?, sexo=?, alergias=?, observaciones=?
                                 WHERE id_nino=? AND id_usuario=?');
            $st->execute([$nombre, $nac, $sexo, $alergias, $obs, $id, $uid]);
        } else {
            $st = db()->prepare('INSERT INTO ninos (id_usuario, nombre, fecha_nacimiento, sexo, alergias, observaciones)
                                 VALUES (?,?,?,?,?,?)');
            $st->execute([$uid, $nombre, $nac, $sexo, $alergias, $obs]);
            $id = (int)db()->lastInsertId();
        }
        salida(['id_nino' => $id]);

    case 'nino_eliminar':
        $id = ninoPropio($in);
        db()->prepare('DELETE FROM ninos WHERE id_nino = ?')->execute([$id]);
        salida(['ok' => true]);

    // ---------- Signos vitales ----------
    case 'vitales':
        $id = ninoPropio($in);
        $st = db()->prepare('SELECT id_signo, fecha_registro, peso_kg, estatura_cm, imc,
                                    presion_sistolica, presion_diastolica, frecuencia_cardiaca
                             FROM signos_vitales WHERE id_nino = ?
                             ORDER BY fecha_registro DESC, id_signo DESC LIMIT 100');
        $st->execute([$id]);
        salida(['registros' => $st->fetchAll()]);

    case 'vitales_guardar':
        $id = ninoPropio($in);
        $peso = numero($in, 'peso_kg', 2, 250, 'El peso (kg)');
        $est  = numero($in, 'estatura_cm', 40, 230, 'La estatura (cm)');
        $sis  = (int)numero($in, 'presion_sistolica', 50, 220, 'La presión sistólica');
        $dia  = (int)numero($in, 'presion_diastolica', 30, 140, 'La presión diastólica');
        $fc   = (int)numero($in, 'frecuencia_cardiaca', 30, 220, 'La frecuencia cardiaca');
        if ($dia >= $sis) fallo('La presión diastólica debe ser menor que la sistólica.');
        $imc = round($peso / (($est / 100) ** 2), 2);
        $st = db()->prepare('INSERT INTO signos_vitales
            (id_nino, peso_kg, estatura_cm, imc, presion_sistolica, presion_diastolica, frecuencia_cardiaca)
            VALUES (?,?,?,?,?,?,?)');
        $st->execute([$id, $peso, $est, $imc, $sis, $dia, $fc]);
        salida(['imc' => $imc]);

    case 'vitales_eliminar':
        $uid = usuarioActual();
        $st = db()->prepare('DELETE s FROM signos_vitales s JOIN ninos n ON n.id_nino = s.id_nino
                             WHERE s.id_signo = ? AND n.id_usuario = ?');
        $st->execute([(int)($in['id'] ?? 0), $uid]);
        salida(['ok' => true]);

    // ---------- Actividad física ----------
    case 'actividad':
        $id = ninoPropio($in);
        $tipos = db()->query('SELECT id_tipo_actividad, nombre FROM tipos_actividad ORDER BY id_tipo_actividad')->fetchAll();
        $st = db()->prepare('SELECT a.id_actividad, a.fecha, a.minutos, t.nombre AS tipo
                             FROM actividades_fisicas a JOIN tipos_actividad t USING (id_tipo_actividad)
                             WHERE a.id_nino = ? ORDER BY a.fecha DESC, a.id_actividad DESC LIMIT 100');
        $st->execute([$id]);
        $st2 = db()->prepare('SELECT COALESCE(SUM(minutos),0) FROM actividades_fisicas
                              WHERE id_nino = ? AND fecha >= DATE_SUB(CURDATE(), INTERVAL 6 DAY)');
        $st2->execute([$id]);
        salida(['tipos' => $tipos, 'registros' => $st->fetchAll(), 'minutos_semana' => (int)$st2->fetchColumn()]);

    case 'actividad_guardar':
        $id = ninoPropio($in);
        $tipo = (int)($in['id_tipo_actividad'] ?? 0);
        $min = (int)numero($in, 'minutos', 1, 600, 'Los minutos');
        $fecha = texto($in, 'fecha', 10) ?: date('Y-m-d');
        if (!fechaValida($fecha) || $fecha > date('Y-m-d')) fallo('Fecha no válida.');
        $st = db()->prepare('INSERT INTO actividades_fisicas (id_nino, id_tipo_actividad, fecha, minutos) VALUES (?,?,?,?)');
        try { $st->execute([$id, $tipo, $fecha, $min]); }
        catch (PDOException $e) { fallo('Tipo de actividad no válido.'); }
        salida(['ok' => true]);

    case 'actividad_eliminar':
        $uid = usuarioActual();
        $st = db()->prepare('DELETE a FROM actividades_fisicas a JOIN ninos n ON n.id_nino = a.id_nino
                             WHERE a.id_actividad = ? AND n.id_usuario = ?');
        $st->execute([(int)($in['id'] ?? 0), $uid]);
        salida(['ok' => true]);

    // ---------- Estado emocional ----------
    case 'animo':
        $id = ninoPropio($in);
        $emociones = db()->query('SELECT id_emocion, nombre FROM emociones ORDER BY id_emocion')->fetchAll();
        $st = db()->prepare('SELECT e.id_estado, e.fecha_registro, e.nota, m.nombre AS emocion
                             FROM estados_animo e JOIN emociones m USING (id_emocion)
                             WHERE e.id_nino = ? ORDER BY e.fecha_registro DESC, e.id_estado DESC LIMIT 100');
        $st->execute([$id]);
        salida(['emociones' => $emociones, 'registros' => $st->fetchAll()]);

    case 'animo_guardar':
        $id = ninoPropio($in);
        $nota = texto($in, 'nota', 2000) ?: null;
        $st = db()->prepare('INSERT INTO estados_animo (id_nino, id_emocion, nota) VALUES (?,?,?)');
        try { $st->execute([$id, (int)($in['id_emocion'] ?? 0), $nota]); }
        catch (PDOException $e) { fallo('Seleccione una emoción.'); }
        salida(['ok' => true]);

    case 'animo_eliminar':
        $uid = usuarioActual();
        $st = db()->prepare('DELETE e FROM estados_animo e JOIN ninos n ON n.id_nino = e.id_nino
                             WHERE e.id_estado = ? AND n.id_usuario = ?');
        $st->execute([(int)($in['id'] ?? 0), $uid]);
        salida(['ok' => true]);

    // ---------- Hábitos ----------
    case 'habitos':
        $id = ninoPropio($in);
        $fecha = texto($in, 'fecha', 10) ?: date('Y-m-d');
        if (!fechaValida($fecha)) fallo('Fecha no válida.');
        $st = db()->prepare('SELECT h.id_habito, h.nombre, COALESCE(r.completado, 0) AS completado
                             FROM habitos h
                             LEFT JOIN registro_habitos r
                               ON r.id_habito = h.id_habito AND r.id_nino = ? AND r.fecha = ?
                             ORDER BY h.id_habito');
        $st->execute([$id, $fecha]);
        salida(['fecha' => $fecha, 'habitos' => $st->fetchAll()]);

    case 'habito_marcar':
        $id = ninoPropio($in);
        $fecha = texto($in, 'fecha', 10) ?: date('Y-m-d');
        if (!fechaValida($fecha) || $fecha > date('Y-m-d')) fallo('Fecha no válida.');
        $st = db()->prepare('INSERT INTO registro_habitos (id_nino, id_habito, fecha, completado) VALUES (?,?,?,?)
                             ON DUPLICATE KEY UPDATE completado = VALUES(completado)');
        try { $st->execute([$id, (int)($in['id_habito'] ?? 0), $fecha, empty($in['completado']) ? 0 : 1]); }
        catch (PDOException $e) { fallo('Hábito no válido.'); }
        salida(['ok' => true]);

    // ---------- Historial y resumen ----------
    case 'historial':
        $id = ninoPropio($in);
        $tipo = texto($in, 'tipo', 30);
        $sql = 'SELECT fecha, tipo, detalle FROM vw_historial_salud WHERE id_nino = ?';
        $par = [$id];
        if ($tipo !== '') { $sql .= ' AND tipo = ?'; $par[] = $tipo; }
        $sql .= ' ORDER BY fecha DESC LIMIT 200';
        $st = db()->prepare($sql);
        $st->execute($par);
        salida(['registros' => $st->fetchAll()]);

    case 'resumen':
        $id = ninoPropio($in);
        $q = function (string $sql, array $p) { $s = db()->prepare($sql); $s->execute($p); return $s->fetch(PDO::FETCH_NUM)[0] ?? null; };
        salida([
            'imc'     => $q('SELECT imc FROM signos_vitales WHERE id_nino=? ORDER BY fecha_registro DESC, id_signo DESC LIMIT 1', [$id]),
            'peso'    => $q('SELECT peso_kg FROM signos_vitales WHERE id_nino=? ORDER BY fecha_registro DESC, id_signo DESC LIMIT 1', [$id]),
            'minutos' => (int)$q('SELECT COALESCE(SUM(minutos),0) FROM actividades_fisicas WHERE id_nino=? AND fecha >= DATE_SUB(CURDATE(), INTERVAL 6 DAY)', [$id]),
            'animo'   => $q('SELECT m.nombre FROM estados_animo e JOIN emociones m USING (id_emocion) WHERE e.id_nino=? ORDER BY e.fecha_registro DESC, e.id_estado DESC LIMIT 1', [$id]),
            'habitos' => (int)$q('SELECT COALESCE(SUM(completado),0) FROM registro_habitos WHERE id_nino=? AND fecha=CURDATE()', [$id]),
            'total_habitos' => (int)$q('SELECT COUNT(*) FROM habitos', []),
        ]);

    // ---------- Encuesta de salud física ----------
    case 'fisica':
        $id = ninoPropio($in);
        $tipos = db()->query('SELECT id_tipo_actividad, nombre FROM tipos_actividad ORDER BY nombre')->fetchAll();
        $st = db()->prepare('SELECT e.id_encuesta_fisica, e.fecha, e.ritmo_cardiaco_reposo, e.temperatura_c,
                                    e.enfermedades_cronicas, e.practica_deporte, e.deporte_principal, t.nombre AS deporte,
                                    e.dias_deporte_semana, e.horas_sueno, e.litros_agua, e.porciones_frutas_verduras,
                                    e.horas_pantalla, e.observaciones
                             FROM encuestas_fisicas e
                             LEFT JOIN tipos_actividad t ON t.id_tipo_actividad = e.deporte_principal
                             WHERE e.id_nino = ? ORDER BY e.fecha DESC, e.id_encuesta_fisica DESC LIMIT 100');
        $st->execute([$id]);
        salida(['tipos' => $tipos, 'opciones' => ENFERMEDADES, 'registros' => $st->fetchAll()]);

    case 'fisica_guardar':
        $id = ninoPropio($in);
        $fecha = texto($in, 'fecha', 10) ?: date('Y-m-d');
        if (!fechaValida($fecha) || $fecha > date('Y-m-d')) fallo('Fecha no válida.');
        $practica = empty($in['practica_deporte']) ? 0 : 1;
        $deporte = null;
        $dias = null;
        if ($practica) {
            $deporte = (int)($in['deporte_principal'] ?? 0) ?: null;
            $dias = opcional($in, 'dias_deporte_semana', 1, 7, 'Los días de deporte');
            $dias = $dias === null ? null : (int)$dias;
        }
        $fc = opcional($in, 'ritmo_cardiaco_reposo', 40, 220, 'El ritmo cardiaco en reposo');
        $temp = opcional($in, 'temperatura_c', 34, 42, 'La temperatura');
        $sueno = opcional($in, 'horas_sueno', 0, 24, 'Las horas de sueño');
        $agua = opcional($in, 'litros_agua', 0, 10, 'Los litros de agua');
        $frutas = opcional($in, 'porciones_frutas_verduras', 0, 15, 'Las porciones de frutas y verduras');
        $pantalla = opcional($in, 'horas_pantalla', 0, 24, 'Las horas de pantalla');
        $enf = valoresSet($in, 'enfermedades_cronicas', ENFERMEDADES);
        $obs = texto($in, 'observaciones', 2000) ?: null;
        try {
            $st = db()->prepare('INSERT INTO encuestas_fisicas
                (id_nino, fecha, ritmo_cardiaco_reposo, temperatura_c, enfermedades_cronicas, practica_deporte,
                 deporte_principal, dias_deporte_semana, horas_sueno, litros_agua, porciones_frutas_verduras,
                 horas_pantalla, observaciones)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)');
            $st->execute([$id, $fecha, $fc === null ? null : (int)$fc, $temp, $enf, $practica, $deporte, $dias,
                          $sueno, $agua, $frutas === null ? null : (int)$frutas, $pantalla, $obs]);
        } catch (PDOException $e) { fallo('No se pudo guardar la encuesta. Revise los datos.'); }
        salida(['ok' => true]);

    case 'fisica_eliminar':
        $uid = usuarioActual();
        $st = db()->prepare('DELETE e FROM encuestas_fisicas e JOIN ninos n ON n.id_nino = e.id_nino
                             WHERE e.id_encuesta_fisica = ? AND n.id_usuario = ?');
        $st->execute([(int)($in['id'] ?? 0), $uid]);
        salida(['ok' => true]);

    // ---------- Encuesta de salud emocional ----------
    case 'emocional':
        $id = ninoPropio($in);
        $emociones = db()->query('SELECT id_emocion, nombre FROM emociones ORDER BY nombre')->fetchAll();
        $st = db()->prepare('SELECT e.id_encuesta_emocional, e.fecha, e.id_emocion, m.nombre AS emocion, e.intensidad,
                                    e.terapias_apoyo, e.meta_bienestar, e.minutos_bienestar, e.fecha_meta, e.avance,
                                    e.autocuidado, e.reflexion
                             FROM encuestas_emocionales e
                             JOIN emociones m ON m.id_emocion = e.id_emocion
                             WHERE e.id_nino = ? ORDER BY e.fecha DESC, e.id_encuesta_emocional DESC LIMIT 100');
        $st->execute([$id]);
        salida(['emociones' => $emociones, 'terapias' => TERAPIAS, 'autocuidado' => AUTOCUIDADO, 'registros' => $st->fetchAll()]);

    case 'emocional_guardar':
        $id = ninoPropio($in);
        $fecha = texto($in, 'fecha', 10) ?: date('Y-m-d');
        if (!fechaValida($fecha) || $fecha > date('Y-m-d')) fallo('Fecha no válida.');
        $emocion = (int)($in['id_emocion'] ?? 0);
        $intensidad = (int)numero($in, 'intensidad', 1, 5, 'La intensidad');
        $terapias = valoresSet($in, 'terapias_apoyo', TERAPIAS);
        $meta = texto($in, 'meta_bienestar', 255) ?: null;
        $minutos = opcional($in, 'minutos_bienestar', 0, 600, 'Los minutos de bienestar');
        $fechaMeta = texto($in, 'fecha_meta', 10) ?: null;
        if ($fechaMeta !== null) {
            if (!fechaValida($fechaMeta)) fallo('Fecha de la meta no válida.');
            if ($fechaMeta < date('Y-m-d')) fallo('La fecha de la meta no puede ser anterior a hoy.');
        }
        $avance = opcional($in, 'avance', 1, 5, 'El avance');
        $auto = valoresSet($in, 'autocuidado', AUTOCUIDADO);
        $ref = texto($in, 'reflexion', 2000) ?: null;
        try {
            $st = db()->prepare('INSERT INTO encuestas_emocionales
                (id_nino, fecha, id_emocion, intensidad, terapias_apoyo, meta_bienestar, minutos_bienestar,
                 fecha_meta, avance, autocuidado, reflexion)
                VALUES (?,?,?,?,?,?,?,?,?,?,?)');
            $st->execute([$id, $fecha, $emocion, $intensidad, $terapias, $meta,
                          $minutos === null ? null : (int)$minutos, $fechaMeta,
                          $avance === null ? null : (int)$avance, $auto, $ref]);
        } catch (PDOException $e) { fallo('Seleccione una emoción.'); }
        salida(['ok' => true]);

    case 'emocional_eliminar':
        $uid = usuarioActual();
        $st = db()->prepare('DELETE e FROM encuestas_emocionales e JOIN ninos n ON n.id_nino = e.id_nino
                             WHERE e.id_encuesta_emocional = ? AND n.id_usuario = ?');
        $st->execute([(int)($in['id'] ?? 0), $uid]);
        salida(['ok' => true]);

    default:
        fallo('Acción no reconocida.', 404);
    }
} catch (PDOException $e) {
    error_log($e->getMessage());
    fallo('Error de base de datos. Verifique config.php y que importó bienestar_mas.sql.', 500);
}
