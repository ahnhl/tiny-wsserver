<?php

// php examples/server.php [port]

require_once __DIR__ . '/../src/WSServer.php';

use ahnhl\TinyWsServer\WSServer;

$port = isset($argv[1]) ? (int)$argv[1] : 2346;

echo "Starting tiny-wsserver on ws://0.0.0.0:{$port}", PHP_EOL;
try {
    (new WSServer($port))->run();
} catch (Exception $e) {
    echo $e->getMessage(), PHP_EOL;
}
