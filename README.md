# 🔌 tiny-wsserver

A **zero-dependency**, lightweight single-file WebSocket server written in pure PHP (`5.6 – 8.x`) using native stream sockets (`stream_socket_server` & `stream_select`).

Based on the [WebSocket Protocol (RFC 6455)](https://www.rfc-editor.org/rfc/rfc6455.txt).

> ⚠️ **Disclaimer:** This is a tiny & lightweight WebSocket server designed for small tools, local prototypes and learning how the WebSocket protocol works rather than heavy high-load projects.

---

## ✨ Features

- **Zero Dependencies**
- **Single-File Core**
- **PHP `5.6 – 8.x` Compatible**
- **Plain (`ws://`) & SSL/TLS (`wss://`) Support**

---

## 📦 Installation

```bash
composer require ahnhl/tiny-wsserver
```

---

## 🚀 Quick Start

```php
<?php

require __DIR__ . '/vendor/autoload.php';

use ahnhl\TinyWsServer\WSServer;

(new WSServer(2346))->run();
```

### SSL & Custom Event Handlers

```php
<?php

require __DIR__ . '/vendor/autoload.php';

use ahnhl\TinyWsServer\WSServer;

(new WSServer(2346))
    ->ssl('/path/to/cert.pem', '/path/to/key.pem')
    ->onConnect(function ($client, $server) {
        $server->broadcast("* user #{$client['id']} joined", array($client['id']));
    })
    ->onMessage(function ($client, $message, $server) {
        return "[#{$client['id']}] {$message}";
    })
    ->onClose(function ($client, $server) {
        $server->broadcast("* user #{$client['id']} left");
    })
    ->run();
```

---

## 🖥️ Examples

The `examples/` directory contains ready-to-run CLI scripts:

```bash
# Basic echo server & client
php examples/server.php
php examples/client.php

# Multi-user chat server & interactive CLI clients
php examples/chat.php
php examples/chat-client-linux.php
php examples/chat-client-win.php

# Generate self-signed cert.pem & key.pem and run SSL server
php examples/get-cert.php
php examples/server-ssl.php

# Check WebSocket ping/pong
php examples/ping.php 127.0.0.1 2346 ssl

# Daemon mode (requires ext-pcntl & ext-posix)
php examples/daemon.php start 2346
```

---

## 📄 License

[MIT](./LICENSE)
