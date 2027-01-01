<?php

declare(strict_types=1);

// Router of the PHP development server for RaspServerTest: the settings API, and an application that uses Rasp::protect().

use MyTraceLight\Rasp\Rasp;
use MyTraceLight\Rasp\RaspBlockedException;

require __DIR__ . '/../../vendor/autoload.php';

$directory = (string) getenv('RASP_TEST_DIR');

if (strpos($_SERVER['REQUEST_URI'], '/api/0/') === 0) {
    file_put_contents($directory . '/requests.log', $_SERVER['REQUEST_URI'] . ' ' . ($_SERVER['HTTP_AUTHORIZATION'] ?? '') . "\n", \FILE_APPEND);
    $response = @file_get_contents($directory . '/settings.txt');
    http_response_code($response === false ? 502 : 200);
    echo $response;

    return;
}

Rasp::init([
    'mode' => $_SERVER['HTTP_X_TEST_MODE'] ?? 'monitor',
    'disabled_rules' => ['sqli.tautology'],
    'cache_dir' => $directory . '/cache',
    'remote' => isset($_SERVER['HTTP_X_TEST_DSN']) ? ['org' => 'acme', 'project' => 'shop', 'dsn' => $_SERVER['HTTP_X_TEST_DSN']] : null,
]);
Rasp::protect();

try {
    Rasp::checkSql('SELECT * FROM t WHERE id = ' . ($_GET['id'] ?? '1'));
} catch (RaspBlockedException $exception) {
    Rasp::sendBlockedResponse($exception);

    return;
}

echo 'handled ' . json_encode($_POST) . ' ' . file_get_contents('php://input');
