<?php

// php examples/client.php [host] [port] [message]

if (PHP_SAPI !== 'cli') {
    exit("Run in command line mode only!" . PHP_EOL);
}

$host = isset($argv[1]) ? $argv[1] : '127.0.0.1';
$port = isset($argv[2]) ? (int)$argv[2] : 2346;
$message = isset($argv[3]) ? $argv[3] : 'ping';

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
    $len = ord($hdr[1]) & 127;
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
    return $payload;
}

// 0. Connect
$socket = @stream_socket_client("tcp://{$host}:{$port}", $errno, $errstr, 5);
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
$response = '';
while (strpos($response, "\r\n\r\n") === false && !feof($socket)) {
    $chunk = fread($socket, 1024);
    if ($chunk === false || $chunk === '') {
        break;
    }
    $response .= $chunk;
}
if (strpos($response, '101') === false) {
    fclose($socket);
    exit("Handshake failed:" . PHP_EOL . $response . PHP_EOL);
}

// 2. Send & receive
fwrite($socket, wsEncodeMasked($message, 1));
echo "> {$message}", PHP_EOL;

$reply = wsReadFrame($socket);
echo $reply !== null ? "< {$reply}" : "< (no response)", PHP_EOL;

// 3. Close connection (opcode 8)
fwrite($socket, wsEncodeMasked('', 8));
fclose($socket);
