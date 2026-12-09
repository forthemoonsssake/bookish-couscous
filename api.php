<?php
/**
 * "Send Everything" backend - InfinityFree compatible (PHP, no database).
 * - Chunked uploads: avoids upload_max_filesize / post_max_size limits.
 * - Everything expires after 24 hours and is deleted automatically.
 */
@set_time_limit(0);
@ignore_user_abort(true);
define('TTL', 24 * 60 * 60);
define('DATA', __DIR__ . '/data');

// ---------- utilidades ----------
function out($arr, $code = 200) {
    while (ob_get_level()) { @ob_end_clean(); }
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    echo json_encode($arr, JSON_UNESCAPED_UNICODE);
    exit;
}
function fail($msg, $code = 400) { out(['error' => $msg], $code); }

function rrmdir($dir) {
    if (!is_dir($dir)) return;
    foreach (scandir($dir) as $f) {
        if ($f === '.' || $f === '..') continue;
        $p = $dir . '/' . $f;
        is_dir($p) ? rrmdir($p) : @unlink($p);
    }
    @rmdir($dir);
}

function ini_bytes($v) {
    $v = trim((string)$v);
    if ($v === '' ) return 0;
    $n = (float)$v;
    switch (strtolower(substr($v, -1))) {
        case 'g': $n *= 1024;
        case 'm': $n *= 1024;
        case 'k': $n *= 1024;
    }
    return (int)$n;
}

function valid_id($id) { return is_string($id) && preg_match('/^[a-z0-9]{10}$/', $id); }
function valid_fid($id) { return is_string($id) && preg_match('/^[a-z0-9]{8,32}$/', $id); }

function meta_path($id) { return DATA . '/' . $id . '/meta.json'; }

function read_meta($id) {
    $p = meta_path($id);
    if (!is_file($p)) return null;
    $m = json_decode(@file_get_contents($p), true);
    return is_array($m) ? $m : null;
}

// Modifica meta.json de forma segura (con bloqueo)
function update_meta($id, $fn) {
    $p = meta_path($id);
    $h = @fopen($p, 'c+');
    if (!$h) fail('Could not open data', 500);
    flock($h, LOCK_EX);
    $raw = stream_get_contents($h);
    $m = json_decode($raw, true);
    if (!is_array($m)) { flock($h, LOCK_UN); fclose($h); fail('Corrupted data', 500); }
    $m = $fn($m);
    ftruncate($h, 0);
    rewind($h);
    fwrite($h, json_encode($m, JSON_UNESCAPED_UNICODE));
    fflush($h);
    flock($h, LOCK_UN);
    fclose($h);
    return $m;
}

// Borra todo lo caducado
function cleanup() {
    $now = time();
    foreach (@scandir(DATA) ?: [] as $d) {
        if (!valid_id($d)) continue;
        $dir = DATA . '/' . $d;
        $m = read_meta($d);
        if ($m === null) {
            if ($now - @filemtime($dir) > TTL) rrmdir($dir);
        } elseif (($m['expires'] ?? 0) <= $now) {
            rrmdir($dir);
        }
    }
}

function load_alive($id) {
    if (!valid_id($id)) fail('Invalid code', 404);
    $m = read_meta($id);
    if ($m === null) fail('Not found or already expired', 404);
    if ($m['expires'] <= time()) { rrmdir(DATA . '/' . $id); fail('This transfer has already expired', 410); }
    return $m;
}

function check_token($m) {
    $t = $_POST['token'] ?? '';
    if (!is_string($t) || !hash_equals($m['token'], $t)) fail('Invalid token', 403);
}

// ---------- preparación ----------
if (!is_dir(DATA)) { @mkdir(DATA, 0755, true); }
if (!is_dir(DATA)) fail('Cannot create the data/ folder. Check permissions.', 500);
if (!is_file(DATA . '/.htaccess')) {
    @file_put_contents(DATA . '/.htaccess',
        "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nOrder allow,deny\nDeny from all\n</IfModule>\n");
}
if (!is_file(DATA . '/index.html')) { @file_put_contents(DATA . '/index.html', ''); }

// limpieza (en cada petición de creación, y al azar en el resto)
$action = $_GET['action'] ?? '';
if ($action === 'init' || mt_rand(1, 10) === 1) cleanup();

// ---------- acciones ----------
switch ($action) {

case 'config': {
    $u = ini_bytes(ini_get('upload_max_filesize'));
    $p = ini_bytes(ini_get('post_max_size'));
    $lim = min($u ?: PHP_INT_MAX, $p ?: PHP_INT_MAX);
    if ($lim === PHP_INT_MAX) $lim = 2 * 1024 * 1024;
    $chunk = (int)floor($lim * 0.8);
    $chunk = max(256 * 1024, min($chunk, 8 * 1024 * 1024));
    out(['chunk' => $chunk, 'ttl' => TTL, 'now' => time()]);
}

case 'init': {
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') fail('Method not allowed', 405);
    $chars = 'abcdefghijkmnpqrstuvwxyz23456789';
    do {
        $id = '';
        for ($i = 0; $i < 10; $i++) $id .= $chars[random_int(0, strlen($chars) - 1)];
    } while (is_dir(DATA . '/' . $id));
    if (!@mkdir(DATA . '/' . $id, 0755)) fail('Could not create the transfer', 500);
    $text = (string)($_POST['text'] ?? '');
    if (strlen($text) > 5 * 1024 * 1024) $text = substr($text, 0, 5 * 1024 * 1024);
    $token = bin2hex(random_bytes(16));
    $now = time();
    $meta = [
        'id' => $id, 'token' => $token, 'created' => $now, 'expires' => $now + TTL,
        'text' => $text, 'files' => [], 'ready' => false,
    ];
    file_put_contents(meta_path($id), json_encode($meta, JSON_UNESCAPED_UNICODE));
    out(['id' => $id, 'token' => $token, 'expires' => $meta['expires'], 'now' => $now]);
}

case 'chunk': {
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') fail('Method not allowed', 405);
    $id = $_POST['id'] ?? '';
    $m = load_alive($id);
    check_token($m);
    $fid = $_POST['fid'] ?? '';
    if (!valid_fid($fid)) fail('Invalid file');
    $offset = (int)($_POST['offset'] ?? 0);
    $size = (int)($_POST['size'] ?? 0);
    $last = ($_POST['last'] ?? '0') === '1';
    if (!isset($_FILES['chunk']) || $_FILES['chunk']['error'] !== UPLOAD_ERR_OK) {
        $e = $_FILES['chunk']['error'] ?? -1;
        fail('Failed to receive chunk (code ' . $e . '). The server rejected the size.', 413);
    }
    $part = DATA . '/' . $id . '/' . $fid . '.part';
    $h = @fopen($part, 'c+b');
    if (!$h) fail('Could not write to disk', 500);
    flock($h, LOCK_EX);
    ftruncate($h, $offset);          // permite reintentos del mismo trozo
    fseek($h, $offset);
    $in = fopen($_FILES['chunk']['tmp_name'], 'rb');
    $written = stream_copy_to_stream($in, $h);
    fclose($in);
    fflush($h);
    flock($h, LOCK_UN);
    fclose($h);
    if ($written === false) fail('Disk full or write error', 507);

    if ($last) {
        clearstatcache(true, $part);
        $final = filesize($part);
        if ($final !== $size) fail('Final size mismatch (' . $final . ' / ' . $size . ')', 409);
        $bin = DATA . '/' . $id . '/' . $fid . '.bin';
        rename($part, $bin);
        $name = trim((string)($_POST['name'] ?? 'file'));
        $name = preg_replace('/[\x00-\x1F\x7F\\\\\/]+/', '_', $name);
        if ($name === '') $name = 'file';
        $name = mb_substr($name, 0, 200);
        $type = strtolower(trim((string)($_POST['type'] ?? '')));
        if (!preg_match('/^[a-z0-9.+-]+\/[a-z0-9.+-]+$/', $type)) $type = 'application/octet-stream';
        update_meta($id, function ($m) use ($fid, $name, $type, $size) {
            $m['files'][] = ['id' => $fid, 'name' => $name, 'type' => $type, 'size' => $size];
            return $m;
        });
    }
    out(['ok' => true]);
}

case 'finish': {
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') fail('Method not allowed', 405);
    $id = $_POST['id'] ?? '';
    $m = load_alive($id);
    check_token($m);
    update_meta($id, function ($m) { $m['ready'] = true; return $m; });
    // borra restos de subidas incompletas
    foreach (glob(DATA . '/' . $id . '/*.part') ?: [] as $p) @unlink($p);
    out(['ok' => true]);
}

case 'info': {
    $m = load_alive($_GET['id'] ?? '');
    if (empty($m['ready'])) fail('The transfer is still uploading. Try again in a few seconds.', 409);
    out([
        'id' => $m['id'], 'created' => $m['created'], 'expires' => $m['expires'],
        'text' => $m['text'], 'files' => $m['files'], 'now' => time(),
    ]);
}

case 'file': {
    $m = load_alive($_GET['id'] ?? '');
    $fid = $_GET['f'] ?? '';
    if (!valid_fid($fid)) fail('Invalid file', 404);
    $info = null;
    foreach ($m['files'] as $f) if ($f['id'] === $fid) $info = $f;
    if (!$info) fail('File not found', 404);
    $path = DATA . '/' . $m['id'] . '/' . $fid . '.bin';
    if (!is_file($path)) fail('File not found', 404);

    $size = filesize($path);
    $start = 0; $end = $size - 1; $status = 200;
    if (isset($_SERVER['HTTP_RANGE']) && preg_match('/bytes=(\d*)-(\d*)/', $_SERVER['HTTP_RANGE'], $r) && $size > 0) {
        if ($r[1] === '' && $r[2] !== '') { $start = max(0, $size - (int)$r[2]); }
        else {
            if ($r[1] !== '') $start = (int)$r[1];
            if ($r[2] !== '') $end = min((int)$r[2], $size - 1);
        }
        if ($start > $end || $start >= $size) {
            header('Content-Range: bytes */' . $size);
            http_response_code(416);
            exit;
        }
        $status = 206;
    }

    // Solo se muestran en el navegador tipos seguros; el resto se descarga
    $safe = '#^(image/(png|jpeg|gif|webp|avif|bmp)|video/(mp4|webm|ogg|quicktime)|audio/(mpeg|ogg|wav|x-wav|mp4|webm|aac|flac)|application/pdf)$#';
    $inline = isset($_GET['inline']) && preg_match($safe, $info['type']);
    $ctype = $inline ? $info['type'] : 'application/octet-stream';

    while (ob_get_level()) { @ob_end_clean(); }
    http_response_code($status);
    header('Content-Type: ' . $ctype);
    header('X-Content-Type-Options: nosniff');
    header('Accept-Ranges: bytes');
    header('Cache-Control: private, max-age=3600');
    $fn = rawurlencode($info['name']);
    $asc = preg_replace('/[^A-Za-z0-9._-]+/', '_', $info['name']);
    header('Content-Disposition: ' . ($inline ? 'inline' : 'attachment') . "; filename=\"$asc\"; filename*=UTF-8''$fn");
    header('Content-Length: ' . ($end - $start + 1));
    if ($status === 206) header("Content-Range: bytes $start-$end/$size");

    if ($size > 0) {
        $h = fopen($path, 'rb');
        fseek($h, $start);
        $left = $end - $start + 1;
        while ($left > 0 && !feof($h) && !connection_aborted()) {
            $buf = fread($h, min(1024 * 256, $left));
            if ($buf === false) break;
            echo $buf;
            $left -= strlen($buf);
            flush();
        }
        fclose($h);
    }
    exit;
}

case 'delete': {
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') fail('Method not allowed', 405);
    $id = $_POST['id'] ?? '';
    $m = load_alive($id);
    check_token($m);
    rrmdir(DATA . '/' . $id);
    out(['ok' => true]);
}

default:
    fail('Unknown action', 404);
}
