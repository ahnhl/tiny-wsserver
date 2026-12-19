<?php

// php examples/server.php [port]
//
// Test clients:
//      php examples/ping.php [host] [port] {ssl}
//      php examples/chat-client-linux.php [host] [port] {ssl}
//      php examples/chat-client-win.php [host] [port] {ssl}

require_once __DIR__ . '/../src/WSServer.php';

use ahnhl\TinyWsServer\WSServer;

$port = isset($argv[1]) ? (int) $argv[1] : 2346;

echo "Chat server listening on ws://0.0.0.0:{$port}\n";

try {
    (new WSServer($port))
        ->onConnect(function ($client, $server) {
            $server->broadcast("* user #{$client['id']} joined", array($client['id']));
            $server->send($client['id'], "* welcome, your id is #{$client['id']}");
        })
        ->onMessage(function ($client, $message, $server) {
            $text = trim($message);
            if ($text === '') {
                return;
            }
            $server->broadcast("[#{$client['id']}] {$text}", array($client['id']));
        })
        ->onClose(function ($client, $server) {
            $server->broadcast("* user #{$client['id']} left", array($client['id']));
        })
        ->run();
} catch (Exception $e) {
    echo $e->getMessage(), PHP_EOL;
}
