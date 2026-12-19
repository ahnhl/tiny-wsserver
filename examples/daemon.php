<?php

// Linux:
//      php examples/daemon.php {start|stop|status} [port]
// Windows (powershell):
//      Start-Process -FilePath "php" -ArgumentList "examples\server.php" -WindowStyle Hidden

if (PHP_SAPI !== 'cli') {
    exit("Run in command line mode only!" . PHP_EOL);
}

if (DIRECTORY_SEPARATOR === '\\') {
    exit("Windows not supported!" . PHP_EOL);
}

if (!function_exists('pcntl_fork') || !function_exists('posix_kill')) {
    exit("Extensions pcntl and posix are required for daemon mode." . PHP_EOL);
}

require_once __DIR__ . '/../src/WSServer.php';

use ahnhl\TinyWsServer\WSServer;

$action = isset($argv[1]) ? $argv[1] : 'start';
$port = isset($argv[2]) ? (int)$argv[2] : 2346;
$pidFile = __DIR__ . "/tiny-wsserver-{$port}.pid";
$logFile = __DIR__ . "/tiny-wsserver-{$port}.log";

function getPid($pidFile)
{
    if (!file_exists($pidFile)) {
        return null;
    }
    $pid = (int)trim(file_get_contents($pidFile));
    if ($pid > 0 && posix_kill($pid, 0)) {
        return $pid;
    }
    @unlink($pidFile);
    return null;
}

switch ($action):
    case 'start':
        // execute after switch
        break;
    case 'stop':
        $pid = getPid($pidFile);
        if (!$pid) {
            echo "Not running", PHP_EOL;
            exit(0);
        }
        posix_kill($pid, SIGTERM);
        for ($i = 0; $i < 20; $i++) {
            if (!posix_kill($pid, 0)) {
                break;
            }
            usleep(100000);
        }
        @unlink($pidFile);
        echo "Stopped (PID: {$pid})", PHP_EOL;
        exit(0);
    case 'status':
        $pid = getPid($pidFile);
        echo $pid ? "Running (PID: {$pid})" : "Not running", PHP_EOL;
        exit(0);
    default:
        exit("Usage: php examples/daemon.php {start|stop|status} [port]" . PHP_EOL);
endswitch;

// start daemon

$existingPid = getPid($pidFile);
if ($existingPid) {
    exit("Already running (PID: {$existingPid})" . PHP_EOL);
}

$pid = pcntl_fork();
if ($pid === -1) {
    exit("Failed to fork process" . PHP_EOL);
}
if ($pid > 0) {
    echo "Started in background (PID: {$pid}, port: {$port}, log: {$logFile})", PHP_EOL;
    exit(0);
}

if (posix_setsid() === -1) {
    exit(1);
}

file_put_contents($pidFile, getmypid() . "\n");
register_shutdown_function(function () use ($pidFile) {
    if (file_exists($pidFile) && (int)trim(file_get_contents($pidFile)) === getmypid()) {
        @unlink($pidFile);
    }
});

fclose(STDIN);
fclose(STDOUT);
fclose(STDERR);

$stdin = fopen('/dev/null', 'r');
$stdout = fopen($logFile, 'ab');
$stderr = fopen($logFile, 'ab');

try {
    (new WSServer($port))->run();
} catch (Exception $e) {
    echo $e->getMessage(), PHP_EOL;
}
