<?php

// php examples/ping.php [host] [port] {ssl}
// php examples/ping.php 127.0.0.1 2346 ssl

if (PHP_SAPI !== 'cli') {
    exit("Run in command line mode only!" . PHP_EOL);
}

$host = isset($argv[1]) ? $argv[1] : '127.0.0.1';
$port = isset($argv[2]) ? (int)$argv[2] : 2346;
$scheme = isset($argv[3]) && $argv[3] === 'ssl' ? 'ssl' : 'tcp';

// functions
function wsEncodeMasked($payload, $opcode = 1)
{
    $len = strlen($payload);
    $head = chr(0x80 | $opcode);
    if ($len <= 125) {
        $head .= chr(0x80 | $len);
    } elseif ($len <= 65535) {
        $head .= chr(0x80 | 126) . pack('n', $len);
    } else {
        $head .= chr(0x80 | 127) . pack('NN', 0, $len);
    }
    $mask = openssl_random_pseudo_bytes(4);
    $masked = '';
    for ($i = 0; $i < $len; $i++) {
        $masked .= $payload[$i] ^ $mask[$i % 4];
    }
    return $head . $mask . $masked;
}

function wsReadFrame($socket)
{
    $hdr = fread($socket, 2);
    if ($hdr === false || strlen($hdr) < 2) {
        return null;
    }
    $opcode = ord($hdr[0]) & 0x0F;
    $len = ord($hdr[1]) & 0x7F;
    if ($len === 126) {
        $ext = fread($socket, 2);
        $len = unpack('n', $ext)[1];
    } elseif ($len === 127) {
        $ext = fread($socket, 8);
        $parts = unpack('Nhigh/Nlow', $ext);
        $len = ($parts['high'] * 4294967296) + $parts['low'];
    }
    $payload = '';
    while (strlen($payload) < $len && !feof($socket)) {
        $chunk = fread($socket, $len - strlen($payload));
        if ($chunk === false || $chunk === '') {
            break;
        }
        $payload .= $chunk;
    }
    return array($payload, $opcode);
}

// 0. Connect
$context = stream_context_create(array(
    'ssl' => array(
        'verify_peer' => false,
        'verify_peer_name' => false,
    ),
));
$socket = @stream_socket_client("{$scheme}://{$host}:{$port}", $errno, $errstr, 5, STREAM_CLIENT_CONNECT, $context);
if (!$socket) {
    exit("Connection failed: {$errstr} ({$errno})" . PHP_EOL);
}
stream_set_timeout($socket, 5, 0);

// 1. Handshake
$secKey = base64_encode(openssl_random_pseudo_bytes(16));
$request = "GET / HTTP/1.1\r\n"
    . "Host: {$host}:{$port}\r\n"
    . "Upgrade: websocket\r\n"
    . "Connection: Upgrade\r\n"
    . "Sec-WebSocket-Key: {$secKey}\r\n"
    . "Sec-WebSocket-Version: 13\r\n\r\n";
fwrite($socket, $request);
$headers = '';
while (strpos($headers, "\r\n\r\n") === false && !feof($socket)) {
    $chunk = fread($socket, 1024);
    if ($chunk === false || $chunk === '') {
        break;
    }
    $headers .= $chunk;
}
if (strpos($headers, '101') === false) {
    fclose($socket);
    exit("Handshake failed:" . PHP_EOL . $headers . PHP_EOL);
}

// 2. Send control-frame ping (opcode 9)
$token = 'ping-' . mt_rand(1000, 9999);
$start = microtime(true);
fwrite($socket, wsEncodeMasked($token, 9));

// 3. Read input frames until pong (opcode 10)
$pong = false;
while (!feof($socket)) {
    list($payload, $opcode) = wsReadFrame($socket);
    if ($opcode === 10 && $payload === $token) {
        $ms = round((microtime(true) - $start) * 1000, 2);
        echo "PONG from {$host}:{$port} payload=\"{$payload}\" time={$ms} ms", PHP_EOL;
        $pong = true;
        break;
    }
}

if (!$pong) {
    fclose($socket);
    exit("No pong received" . PHP_EOL);
}

// 4. Close connection (opcode 8)
fwrite($socket, wsEncodeMasked('', 8));
fclose($socket);
