<?php

// php examples/get-cert.php [host] [days] [output-directory]

if (PHP_SAPI !== 'cli') {
    exit("Run in command line mode only!" . PHP_EOL);
}

if (!extension_loaded('openssl')) {
    exit("PHP openssl extension is required." . PHP_EOL);
}

$cn = isset($argv[1]) ? $argv[1] : '127.0.0.1';
$days = isset($argv[2]) ? max(1, (int)$argv[2]) : 365;
$output = isset($argv[3]) ? rtrim($argv[3], "/\\") : __DIR__;

if (!is_dir($output) && !@mkdir($output, 0755, true)) {
    exit("Failed to create output directory: {$output}" . PHP_EOL);
}

$certFile = $output . DIRECTORY_SEPARATOR . 'cert.pem';
$keyFile = $output . DIRECTORY_SEPARATOR . 'key.pem';

$config = array(
    'private_key_bits' => 2048,
    'private_key_type' => OPENSSL_KEYTYPE_RSA,
    'digest_alg' => 'sha256',
);

$cnfCandidates = array(
    getenv('OPENSSL_CONF'),
    dirname(PHP_BINARY) . DIRECTORY_SEPARATOR . 'extras' . DIRECTORY_SEPARATOR . 'ssl' . DIRECTORY_SEPARATOR . 'openssl.cnf',
    dirname(PHP_BINARY) . DIRECTORY_SEPARATOR . 'openssl.cnf',
    '/etc/ssl/openssl.cnf',
    '/usr/local/etc/openssl/openssl.cnf',
);

foreach ($cnfCandidates as $candidate) {
    if ($candidate && is_file($candidate)) {
        $config['config'] = $candidate;
        break;
    }
}

$privateKey = openssl_pkey_new($config);
if ($privateKey === false) {
    exit("Failed to generate private key: " . openssl_error_string() . PHP_EOL);
}

$csr = openssl_csr_new(array('commonName' => $cn), $privateKey, $config);
if ($csr === false) {
    exit("Failed to create CSR: " . openssl_error_string() . PHP_EOL);
}

$x509 = openssl_csr_sign($csr, null, $privateKey, $days, $config, mt_rand(1, 2147483647));
if ($x509 === false) {
    exit("Failed to sign certificate: " . openssl_error_string() . PHP_EOL);
}

if (!openssl_x509_export_to_file($x509, $certFile)) {
    exit("Failed to write certificate to {$certFile}" . PHP_EOL);
}

if (!openssl_pkey_export_to_file($privateKey, $keyFile, null, $config)) {
    exit("Failed to write private key to {$keyFile}" . PHP_EOL);
}

@chmod($keyFile, 0600);

echo "Generated self-signed certificate:", PHP_EOL;
echo "  CN:   {$cn}", PHP_EOL;
echo "  Days: {$days}", PHP_EOL;
echo "  Cert: {$certFile}", PHP_EOL;
echo "  Key:  {$keyFile}", PHP_EOL;
