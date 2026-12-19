<?php

if (PHP_SAPI !== 'cli') {
    exit("Run in command line mode only!" . PHP_EOL);
}

// stdin local bridge
if (isset($argv[1]) && $argv[1] === '--stdin-pipe') {
    $bridgePort = isset($argv[2]) ? (int)$argv[2] : 0;
    $bridge = @stream_socket_client("tcp://127.0.0.1:{$bridgePort}", $errno, $errstr, 5);
    if (!$bridge) {
        exit(1);
    }
    while (!feof(STDIN)) {
        $line = fgets(STDIN);
        if ($line === false) {
            break;
        }
        if (@fwrite($bridge, $line) === false) {
            break;
        }
        fflush($bridge);
    }
    fclose($bridge);
    exit(0);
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

function wsDecodeServerFrame(&$buf)
{
    if (strlen($buf) < 2) {
        return false;
    }
    $opcode = ord($buf[0]) & 0x0F;
    $masked = (ord($buf[1]) & 0x80) !== 0;
    $len = ord($buf[1]) & 0x7F;
    $offset = 2;
    if ($len === 126) {
        if (strlen($buf) < 4) {
            return false;
        }
        $unpacked = unpack('n', substr($buf, 2, 2));
        $len = $unpacked[1];
        $offset = 4;
    } elseif ($len === 127) {
        if (strlen($buf) < 10) {
            return false;
        }
        $parts = unpack('Nhigh/Nlow', substr($buf, 2, 8));
        $len = ($parts['high'] * 4294967296) + $parts['low'];
        $offset = 10;
    }
    $mask = '';
    if ($masked) {
        if (strlen($buf) < $offset + 4) {
            return false;
        }
        $mask = substr($buf, $offset, 4);
        $offset += 4;
    }
    if (strlen($buf) < $offset + $len) {
        return false;
    }
    $payload = substr($buf, $offset, $len);
    if ($masked) {
        for ($i = 0; $i < $len; $i++) {
            $payload[$i] = $payload[$i] ^ $mask[$i % 4];
        }
    }
    $buf = substr($buf, $offset + $len);
    return array('opcode' => $opcode, 'payload' => $payload);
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

// 2. Settings & local stdin bridge
$headerEnd = strpos($headers, "\r\n\r\n") + 4;
$buffer = substr($headers, $headerEnd);
stream_set_blocking($socket, false);
stream_set_read_buffer($socket, 0);
ob_implicit_flush(true);
$inputServer = @stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
if (!$inputServer) {
    fclose($socket);
    exit("Failed to start local stdin bridge: {$errstr} ({$errno})" . PHP_EOL);
}
$localName = stream_socket_get_name($inputServer, false);
$sep = strrpos($localName, ':');
$bridgePort = (int)substr($localName, $sep + 1);
$cmd = escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' --stdin-pipe ' . $bridgePort;
$descriptors = array(
    0 => STDIN,
    1 => array('file', 'NUL', 'w'),
    2 => array('file', 'NUL', 'w'),
);
$helperProc = @proc_open($cmd, $descriptors, $pipes);
if (!is_resource($helperProc)) {
    fclose($inputServer);
    fclose($socket);
    exit("Failed to spawn stdin reader process" . PHP_EOL);
}
$inputConnection = @stream_socket_accept($inputServer, 5);
fclose($inputServer);
if (!$inputConnection) {
    @proc_terminate($helperProc);
    @proc_close($helperProc);
    fclose($socket);
    exit("Stdin bridge connection timed out" . PHP_EOL);
}
stream_set_blocking($inputConnection, false);
stream_set_read_buffer($inputConnection, 0);
echo "Connected to {$host}:{$port}. Type message and press Enter (/quit to exit).", PHP_EOL;

// 3. Main process
$inputBuffer = '';
$shouldExit = false;
while (!$shouldExit) {
    $read = array($socket, $inputConnection);
    $write = null;
    $except = null;
    @stream_select($read, $write, $except, 0, 50000);
    while (($chunk = @fread($socket, 65535)) !== false && $chunk !== '') {
        $buffer .= $chunk;
    }
    if (feof($socket)) {
        echo PHP_EOL, "Disconnected by server.", PHP_EOL;
        break;
    }
    while (($frame = wsDecodeServerFrame($buffer)) !== false) {
        if ($frame['opcode'] === 8) {
            echo PHP_EOL, "Server closed connection.", PHP_EOL;
            $shouldExit = true;
            break;
        }
        if ($frame['opcode'] === 9) {
            @fwrite($socket, wsEncodeMasked($frame['payload'], 10));
            continue;
        }
        if ($frame['opcode'] === 1) {
            echo $frame['payload'], PHP_EOL;
        }
    }
    if ($shouldExit) {
        break;
    }
    while (($inputChunk = @fread($inputConnection, 8192)) !== false && $inputChunk !== '') {
        $inputBuffer .= $inputChunk;
    }
    while (($pos = strpos($inputBuffer, "\n")) !== false) {
        $line = substr($inputBuffer, 0, $pos + 1);
        $inputBuffer = substr($inputBuffer, $pos + 1);
        $text = rtrim($line, "\r\n");
        if ($text === '/quit') {
            @fwrite($socket, wsEncodeMasked('', 8));
            $shouldExit = true;
            break;
        }
        if ($text !== '') {
            @fwrite($socket, wsEncodeMasked($text, 1));
        }
    }
    if (!$shouldExit && feof($inputConnection)) {
        @fwrite($socket, wsEncodeMasked('', 8));
        break;
    }
}

@fclose($inputConnection);
@proc_terminate($helperProc);
@proc_close($helperProc);
@fclose($socket);
