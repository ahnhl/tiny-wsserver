<?php
/*
 * tiny-wsserver compatible with PHP 5.6 - 8.x
 * Quick Start:
 *      use ahnhl\TinyWsServer\WSServer;
 *      (new WSServer(2346))->ssl('/path/to/cert.pem', '/path/to/key.pem')->onMessage($handler)->run();
 */

namespace ahnhl\TinyWsServer;

class WSServer
{
    protected $host = '0.0.0.0';
    protected $port = 2346;
    protected $server = null;
    protected $SSL = false;
    protected $cert = null;
    protected $key = null;
    protected $onMessageHandler = null;
    protected $onConnectHandler = null;
    protected $onCloseHandler = null;
    protected $clients = array();

    public function __construct($port = 2346, $host = '0.0.0.0')
    {
        if (PHP_SAPI !== 'cli') {
            throw new \Exception("Run in command line mode only!");
        }
        $this->port = (int)$port;
        $this->host = $host;
    }

    public function ssl($cert, $key)
    {
        if (!$cert || !file_exists($cert)) {
            throw new \Exception("SSL certificate file not found");
        }
        if (!$key || !file_exists($key)) {
            throw new \Exception("SSL private key file not found");
        }
        $this->SSL = true;
        $this->cert = $cert;
        $this->key = $key;
        return $this;
    }

    public function onMessage($handler)
    {
        if (!is_callable($handler)) {
            throw new \Exception("onMessage handler must be callable");
        }
        $this->onMessageHandler = $handler;
        return $this;
    }

    public function onConnect($handler)
    {
        if (!is_callable($handler)) {
            throw new \Exception("onConnect handler must be callable");
        }
        $this->onConnectHandler = $handler;
        return $this;
    }

    public function onClose($handler)
    {
        if (!is_callable($handler)) {
            throw new \Exception("onClose handler must be callable");
        }
        $this->onCloseHandler = $handler;
        return $this;
    }

    public function broadcast($payload, $excludeIds = array(), $type = 'text')
    {
        $frame = self::encode($payload, $type);
        if ($frame === false) {
            return 0;
        }
        $i = 0;
        foreach ($this->clients as $id => $client) {
            if ($client['status'] !== 1 || in_array($id, $excludeIds, true)) {
                continue;
            }
            if (@fwrite($client['socket'], $frame) !== false) {
                $i++;
            }
        }
        return $i;
    }

    public function send($id, $payload, $type = 'text')
    {
        if (!isset($this->clients[$id])) {
            return false;
        }
        $frame = self::encode($payload, $type);
        if ($frame === false) {
            return false;
        }
        return @fwrite($this->clients[$id]['socket'], $frame) !== false;
    }

    private function createServerSocket()
    {
        $address = "tcp://{$this->host}:{$this->port}";
        if ($this->SSL) {
            $context = stream_context_create();
            stream_context_set_option($context, 'ssl', 'local_cert', $this->cert);
            stream_context_set_option($context, 'ssl', 'local_pk', $this->key);
            stream_context_set_option($context, 'ssl', 'verify_peer', false);
            stream_context_set_option($context, 'ssl', 'verify_peer_name', false);
            stream_context_set_option($context, 'socket', 'backlog', 1024);
            $this->server = stream_socket_server(
                $address,
                $errorNumber,
                $errorText,
                STREAM_SERVER_BIND | STREAM_SERVER_LISTEN,
                $context
            );
            if ($this->server) {
                stream_socket_enable_crypto($this->server, false);
                stream_set_blocking($this->server, false);
            }
        } else {
            $this->server = stream_socket_server(
                $address,
                $errorNumber,
                $errorText
            );
        }
        if (!$this->server) {
            throw new \Exception("Cant create socket server: $errorText ($errorNumber)");
        }
    }

    public function run()
    {
        $this->createServerSocket();
        $this->clients = array();

        // main process
        while (true) {
            $read = array($this->server);
            $write = array();
            $except = null;

            foreach ($this->clients as $client) {
                $read[] = $client['socket'];
                if ($client['status'] === 0) {
                    $write[] = $client['socket'];
                }
            }

            // something happened?
            if (@stream_select($read, $write, $except, null) === false) {
                continue;
            }

            // save new client
            if (($serverKey = array_search($this->server, $read, true)) !== false) {
                if ($socket = @stream_socket_accept($this->server, 0, $remote)) {
                    if ($this->SSL) {
                        stream_set_blocking($socket, true);
                        $crypto = @stream_socket_enable_crypto($socket, true, STREAM_CRYPTO_METHOD_TLS_SERVER);
                        if (!$crypto) {
                            fclose($socket);
                            unset($read[$serverKey]);
                            continue;
                        }
                    }
                    stream_set_blocking($socket, false);
                    $id = (int)$socket;
                    $pos = strrpos($remote, ':');
                    $ip = $pos !== false ? trim(substr($remote, 0, $pos), '[]') : $remote;
                    $port = $pos !== false ? (int)substr($remote, $pos + 1) : null;
                    $this->clients[$id] = array(
                        'id' => $id,
                        'socket' => $socket,
                        'ip' => $ip,
                        'port' => $port,
                        'remote' => $remote,
                        'status' => -1,
                        'key' => false,
                        'buffer' => '',
                    );
                    print "knock-knock $id ($ip)" . PHP_EOL;
                }
                unset($read[$serverKey]);
            }

            // get messages from clients
            foreach ($read as $socket) {
                $id = (int)$socket;
                if (!isset($this->clients[$id])) {
                    continue;
                }
                switch ($this->clients[$id]['status']):
                    // new client
                    case -1:
                        $key = self::readKey($socket);
                        if ($key !== false) {
                            $this->clients[$id]['key'] = $key;
                            $this->clients[$id]['status'] = 0;
                        } else {
                            $this->disconnect($id, "closed $id");
                        }
                        break;
                    // new client without handshake
                    case 0:
                        break;
                    // fine client
                    case 1:
                        $data = @fread($socket, 65535);
                        if ($data === false || $data === '') {
                            if (feof($socket) || $data === false) {
                                $this->disconnect($id, "client $id disconnected");
                            }
                            break;
                        }
                        $this->clients[$id]['buffer'] .= $data;
                        while ($this->clients[$id]['buffer'] !== '') {
                            $msg = self::decode($this->clients[$id]['buffer']);
                            if ($msg === false) {
                                break;
                            }
                            if (!empty($msg['error'])) {
                                $this->disconnect($id, "client $id protocol error: {$msg['error']}");
                                break;
                            }
                            if ($msg['type'] === 'close') {
                                $this->send($id, '', 'close');
                                $this->disconnect($id, "client $id disconnected");
                                break;
                            }
                            if ($msg['type'] === 'ping') {
                                $this->send($id, $msg['payload'], 'pong');
                                continue;
                            }
                            if ($msg['type'] === 'text' || $msg['type'] === 'binary') {
                                $this->dispatchMessage($id, $msg['payload']);
                            }
                        }
                        break;
                endswitch;
            }

            // handshake with new clients
            foreach ($write as $socket) {
                $id = (int)$socket;
                if (!isset($this->clients[$id]) || $this->clients[$id]['status'] !== 0) {
                    continue;
                }
                self::handshake($socket, $this->clients[$id]['key']);
                $this->clients[$id]['status'] = 1;
                if ($this->onConnectHandler !== null) {
                    call_user_func($this->onConnectHandler, $this->getClientInfo($id), $this);
                }
                $this->clients[$id]['key'] = false;
                print "client $id connected" . PHP_EOL;
            }
        }
    }

    private function dispatchMessage($id, $payload)
    {
        // reply with echo
        if ($this->onMessageHandler === null) {
            print "client $id: $payload" . PHP_EOL;
            $this->send($id, $payload === 'ping' ? 'pong' : $payload);
            return;
        }

        // message handler
        $reply = call_user_func($this->onMessageHandler, $this->getClientInfo($id), $payload, $this);
        if (is_string($reply) && $reply !== '') {
            $this->send($id, $reply);
        }
    }

    private function disconnect($id, $log = '')
    {
        if (isset($this->clients[$id])) {
            if ($this->clients[$id]['status'] === 1 && $this->onCloseHandler !== null) {
                call_user_func($this->onCloseHandler, $this->getClientInfo($id), $this);
            }
            if (is_resource($this->clients[$id]['socket'])) {
                @fclose($this->clients[$id]['socket']);
            }
            unset($this->clients[$id]);
        }
        if ($log) {
            print $log . PHP_EOL;
        }
    }

    private function getClientInfo($id)
    {
        return array(
            'id' => $this->clients[$id]['id'],
            'ip' => $this->clients[$id]['ip'],
            'port' => $this->clients[$id]['port'],
            'remote' => $this->clients[$id]['remote'],
            'socket' => $this->clients[$id]['socket'],
        );
    }

    // >> WebSocket functions: handshake, readKey, decode, encode >>

    private static function handshake($socket, $key)
    {
        $accept = base64_encode(pack('H*', sha1($key . '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')));
        @fwrite(
            $socket,
            "HTTP/1.1 101 Switching Protocols\r\n" .
            "Upgrade: websocket\r\n" .
            "Connection: Upgrade\r\n" .
            "Sec-WebSocket-Accept: $accept\r\n\r\n"
        );
    }

    private static function readKey($socket)
    {
        $headers = @fread($socket, 10000);
        if ($headers === false || $headers === '') {
            return false;
        }
        if (!preg_match('/^Sec-WebSocket-Key:\s*(.+?)\s*$/mi', $headers, $matches)) {
            return false;
        }
        return trim($matches[1]);
    }

    private static function decode(&$data)
    {
        if (strlen($data) < 2) {
            return false;
        }
        $unmaskedPayload = '';
        $decodedData = array();
        $firstByteBinary = sprintf('%08b', ord($data[0]));
        $secondByteBinary = sprintf('%08b', ord($data[1]));
        $opcode = bindec(substr($firstByteBinary, 4, 4));
        $isMasked = $secondByteBinary[0] === '1';
        $payloadLength = ord($data[1]) & 127;
        if (!$isMasked) {
            $data = '';
            return array('type' => '', 'payload' => '', 'error' => 'protocol error (1002)');
        }
        switch ($opcode):
            case 1:
                $decodedData['type'] = 'text';
                break;
            case 2:
                $decodedData['type'] = 'binary';
                break;
            case 8:
                $decodedData['type'] = 'close';
                break;
            case 9:
                $decodedData['type'] = 'ping';
                break;
            case 10:
                $decodedData['type'] = 'pong';
                break;
            default:
                $data = '';
                return array('type' => '', 'payload' => '', 'error' => 'unknown opcode (1003)');
        endswitch;
        if ($payloadLength === 126) {
            if (strlen($data) < 8) {
                return false;
            }
            $mask = substr($data, 4, 4);
            $payloadOffset = 8;
            $dataLength = bindec(sprintf('%08b', ord($data[2])) . sprintf('%08b', ord($data[3]))) + $payloadOffset;
        } elseif ($payloadLength === 127) {
            if (strlen($data) < 14) {
                return false;
            }
            $mask = substr($data, 10, 4);
            $payloadOffset = 14;
            $tmp = '';
            for ($i = 0; $i < 8; $i++) {
                $tmp .= sprintf('%08b', ord($data[$i + 2]));
            }
            $dataLength = bindec($tmp) + $payloadOffset;
        } else {
            if (strlen($data) < 6) {
                return false;
            }
            $mask = substr($data, 2, 4);
            $payloadOffset = 6;
            $dataLength = $payloadLength + $payloadOffset;
        }
        if (strlen($data) < $dataLength) {
            return false;
        }
        for ($i = $payloadOffset; $i < $dataLength; $i++) {
            $j = $i - $payloadOffset;
            $unmaskedPayload .= $data[$i] ^ $mask[$j % 4];
        }
        $data = substr($data, $dataLength);
        $decodedData['payload'] = $unmaskedPayload;
        return $decodedData;
    }

    private static function encode($payload, $type = 'text', $masked = false)
    {
        $frameHead = array();
        $payloadLength = strlen($payload);
        switch ($type):
            case 'text':
                $frameHead[0] = 129;
                break;
            case 'binary':
                $frameHead[0] = 130;
                break;
            case 'close':
                $frameHead[0] = 136;
                break;
            case 'ping':
                $frameHead[0] = 137;
                break;
            case 'pong':
                $frameHead[0] = 138;
                break;
            default:
                return false;
        endswitch;
        if ($payloadLength > 65535) {
            $payloadLengthBin = str_split(sprintf('%064b', $payloadLength), 8);
            $frameHead[1] = ($masked === true) ? 255 : 127;
            for ($i = 0; $i < 8; $i++) {
                $frameHead[$i + 2] = bindec($payloadLengthBin[$i]);
            }
            if ($frameHead[2] > 127) {
                return false;
            }
        } elseif ($payloadLength > 125) {
            $payloadLengthBin = str_split(sprintf('%016b', $payloadLength), 8);
            $frameHead[1] = ($masked === true) ? 254 : 126;
            $frameHead[2] = bindec($payloadLengthBin[0]);
            $frameHead[3] = bindec($payloadLengthBin[1]);
        } else {
            $frameHead[1] = ($masked === true) ? $payloadLength + 128 : $payloadLength;
        }
        foreach (array_keys($frameHead) as $i) {
            $frameHead[$i] = chr($frameHead[$i]);
        }
        $mask = array();
        if ($masked === true) {
            for ($i = 0; $i < 4; $i++) {
                $mask[$i] = chr(mt_rand(0, 255));
            }
            $frameHead = array_merge($frameHead, $mask);
        }
        $frame = implode('', $frameHead);
        for ($i = 0; $i < $payloadLength; $i++) {
            $frame .= ($masked === true) ? $payload[$i] ^ $mask[$i % 4] : $payload[$i];
        }
        return $frame;
    }
}
