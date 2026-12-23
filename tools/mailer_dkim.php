<?php
/**
 * Makes a DKIM key pair and checks its DNS record. Run it with no arguments for the usage text.
 */

// Before anything else is loaded: a web request gets nothing
if (php_sapi_name() != 'cli') {
    http_response_code(403);
    die('Cannot run');
}

require_once __DIR__ . '/class-djebel-plugin-mailer-dkim-tool.php';

$args = array_slice($argv, 1);
$exit_code = Djebel_Plugin_Mailer_Dkim_Tool::run($args);

exit($exit_code);
