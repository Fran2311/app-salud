<?php
// Datos de conexión a MySQL para XAMPP local.
const DB_HOST = 'localhost';
const DB_NAME = '24330051920011';
const DB_USER = 'root';
const DB_PASS = '';

// Zona horaria de la escuela. Así PHP y MySQL usan la misma fecha de hoy.
date_default_timezone_set('America/Mexico_City');


function db(): PDO {
    static $pdo = null;
    if ($pdo === null) {
        $pdo = new PDO(
            'mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=utf8mb4',
            DB_USER,
            DB_PASS,
            [
                PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES   => false,
            ]
        );
        $pdo->exec("SET time_zone = '-06:00'");
    }
    return $pdo;
}
