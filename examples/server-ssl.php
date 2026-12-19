<?php

// Get openssl certificate:
//      php examples/get-cert.php [host] [days] [output-directory]
// Test server:
//      php examples/server-ssl.php [port] [cert-file] [key-file]
// Test clients:
//      php examples/ping.php [host] [port] {ssl}
//      php examples/chat-client-linux.php [host] [port] {ssl}
//      php examples/chat-client-win.php [host] [port] {ssl}

require_once __DIR__ . '/../src/WSServer.php';

use ahnhl\TinyWsServer\WSServer;

$port = isset($argv[1]) ? (int)$argv[1] : 2346;
$crt = isset($argv[2]) ? $argv[2] : __DIR__ . '/cert.pem';
$key = isset($argv[3]) ? $argv[3] : __DIR__ . '/key.pem';

echo "Starting SSL WebSocket server on wss://0.0.0.0:{$port}", PHP_EOL;

try {
    (new WSServer($port))
        ->ssl($crt, $key)
        ->onConnect(function ($client, $server) {
            $server->send($client['id'], "connected over TLS (id #{$client['id']})");
        })
        ->onMessage(function ($client, $message, $server) {
            echo "[ssl {$client['ip']}:{$client['port']}] #{$client['id']}: {$message}", PHP_EOL;
            return $message === 'ping' ? 'pong' : "ssl echo: {$message}";
        })
        ->onClose(function ($client) {
            echo "[ssl] #{$client['id']} disconnected", PHP_EOL;
        })
        ->run();
} catch (Exception $e) {
    echo $e->getMessage(), PHP_EOL;
}
