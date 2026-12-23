<?php
/**
 * Makes a DKIM key pair, prints the DNS record that publishes its public half, and checks the
 * published record against the key. It needs no framework, so it also runs on a machine that has
 * only this folder.
 */
class Djebel_Plugin_Mailer_Dkim_Tool
{
    const DEFAULT_SELECTOR = 'orb_mail_dkim';

    // The size every large mail service accepts and a DNS record can hold
    const KEY_BITS = 2048;

    // The longest one quoted string of a TXT record can be
    const MAX_TXT_STRING_LEN = 255;

    // The variable a site's server holds the passphrase in
    const PASSPHRASE_ENV_KEY = 'DJEBEL_APP_PLUGINS_DJEBEL_MAILER_DKIM_PASSPHRASE';

    // Folder names servers commonly serve a site from
    const WEB_ROOT_NAMES = [ 'public', 'public_html', 'htdocs', 'httpdocs', 'wwwroot', 'webroot', ];

    // A folder holding one of these is served too, whatever its name
    const WEB_ROOT_FILES = [ 'index.php', 'index.html', 'index.htm', 'dj-content', ];

    /**
     * Runs one command and reports what went wrong on stderr.
     * @param array $args the command line without the script's name
     * @return int the exit code: 0 done, 1 failed, 2 used the wrong way
     */
    public static function run($args = [])
    {
        $params = Djebel_Plugin_Mailer_Dkim_Tool::parseArgs($args);

        try {
            // Both commands read a key. Without openssl its functions don't exist, a fatal error
            if (!extension_loaded('openssl')) {
                throw new RuntimeException('PHP has no openssl extension');
            }

            if ($params['command'] == 'generate') {
                $is_done = Djebel_Plugin_Mailer_Dkim_Tool::runGenerate($params);
            } elseif ($params['command'] == 'check') {
                $is_done = Djebel_Plugin_Mailer_Dkim_Tool::runCheck($params);
            } else {
                $usage = Djebel_Plugin_Mailer_Dkim_Tool::getUsage();
                Djebel_Plugin_Mailer_Dkim_Tool::stderr($usage);

                return 2;
            }
        } catch (RuntimeException $e) {
            $error_msg = $e->getMessage();
            Djebel_Plugin_Mailer_Dkim_Tool::stderr("Error: {$error_msg}");

            return 1;
        }

        $exit_code = $is_done ? 0 : 1;

        return $exit_code;
    }

    /**
     * Reads the command and its --name=value options.
     * @param array $args
     * @return array command, domain, selector, key_file, zone
     */
    public static function parseArgs($args = [])
    {
        $params = [
            'command' => '',
            'domain' => '',
            'selector' => self::DEFAULT_SELECTOR,
            'key_file' => '',
            'zone' => '',
        ];

        foreach ($args as $arg) {
            if (strpos($arg, '--') !== 0) {
                $params['command'] = $arg;
                continue;
            }

            $option = substr($arg, 2);
            $option_parts = explode('=', $option, 2);
            $option_name = str_replace('-', '_', $option_parts[0]);
            $option_val = isset($option_parts[1]) ? $option_parts[1] : '';

            // An option it does not know, --help among them, leads to the usage text
            if (!isset($params[$option_name]) || ($option_name == 'command')) {
                $params['command'] = '';
                break;
            }

            $params[$option_name] = trim($option_val);
        }

        return $params;
    }

    /**
     * @return string
     */
    public static function getUsage()
    {
        $usage_lines = [
            'Makes a DKIM key pair for a site and checks its DNS record.',
            '',
            'Usage:',
            '  php mailer_dkim.php generate --domain=example.com --key-file=/home/me/private/dkim.pem',
            '  php mailer_dkim.php check --domain=example.com --key-file=/home/me/private/dkim.pem',
            '',
            'Options:',
            '  --domain    the domain emails are sent from, a subdomain included',
            '  --key-file  the file of the private key: generate creates it, check reads it',
            '  --selector  the name of the record before ._domainkey, default ' . self::DEFAULT_SELECTOR,
            '  --zone      the DNS zone the record goes in, looked up when not given',
            '',
            'A key with a passphrase: put it in ' . self::PASSPHRASE_ENV_KEY . '.',
        ];

        $usage = implode("\n", $usage_lines);

        return $usage;
    }

    /**
     * The generate command: makes the key, writes its file and prints the DNS record.
     * @param array $params domain, selector, key_file, zone
     * @return bool
     * @throws RuntimeException
     */
    public static function runGenerate($params = [])
    {
        $domain = Djebel_Plugin_Mailer_Dkim_Tool::formatDomain($params['domain']);
        $selector = Djebel_Plugin_Mailer_Dkim_Tool::validateSelector($params['selector']);
        $passphrase = Djebel_Plugin_Mailer_Dkim_Tool::getPassphrase();
        $key_file = Djebel_Plugin_Mailer_Dkim_Tool::validateNewKeyFile($params['key_file']);

        // Before the key is made, so a zone that doesn't fit leaves no key file behind
        $record_params = [
            'domain' => $domain,
            'selector' => $selector,
            'zone' => $params['zone'],
        ];

        $record = Djebel_Plugin_Mailer_Dkim_Tool::buildRecordName($record_params);
        $private_key = Djebel_Plugin_Mailer_Dkim_Tool::generatePrivateKey($passphrase);

        $write_params = [
            'key_file' => $key_file,
            'private_key' => $private_key,
        ];

        $key_file = Djebel_Plugin_Mailer_Dkim_Tool::writeKeyFile($write_params);

        // Read back from the file, so the record printed is the one of the key that was stored
        $key_params = [
            'key_file' => $key_file,
            'passphrase' => $passphrase,
        ];

        $public_key = Djebel_Plugin_Mailer_Dkim_Tool::loadPublicKey($key_params);
        $record['value'] = Djebel_Plugin_Mailer_Dkim_Tool::buildRecordValue($public_key);

        Djebel_Plugin_Mailer_Dkim_Tool::println("Private key written, readable by its owner only: {$key_file}");

        $key_dir = dirname($key_file);
        $git_dir = Djebel_Plugin_Mailer_Dkim_Tool::findGitDir($key_dir);

        if (!empty($git_dir)) {
            Djebel_Plugin_Mailer_Dkim_Tool::stderr("Warning: {$git_dir} is a git repo. Keep the key out of it: anyone who reads the repo could sign as {$domain}.");
        }

        $record_text = Djebel_Plugin_Mailer_Dkim_Tool::formatRecord($record);
        $is_printed = Djebel_Plugin_Mailer_Dkim_Tool::println($record_text);

        return $is_printed;
    }

    /**
     * The check command: looks the record up and compares it with the key's file.
     * @param array $params domain, selector, key_file, zone
     * @return bool true when the published record is the key's
     * @throws RuntimeException
     */
    public static function runCheck($params = [])
    {
        $domain = Djebel_Plugin_Mailer_Dkim_Tool::formatDomain($params['domain']);
        $selector = Djebel_Plugin_Mailer_Dkim_Tool::validateSelector($params['selector']);
        $passphrase = Djebel_Plugin_Mailer_Dkim_Tool::getPassphrase();

        $key_params = [
            'key_file' => $params['key_file'],
            'passphrase' => $passphrase,
        ];

        $public_key = Djebel_Plugin_Mailer_Dkim_Tool::loadPublicKey($key_params);

        $record_params = [
            'domain' => $domain,
            'selector' => $selector,
            'zone' => $params['zone'],
        ];

        $record = Djebel_Plugin_Mailer_Dkim_Tool::buildRecordName($record_params);
        $record['value'] = Djebel_Plugin_Mailer_Dkim_Tool::buildRecordValue($public_key);
        $record_name = $record['name'];
        $txt_values = Djebel_Plugin_Mailer_Dkim_Tool::lookUpTxt($record_name);

        $compare_params = [
            'txt_values' => $txt_values,
            'public_key' => $public_key,
        ];

        $problem = Djebel_Plugin_Mailer_Dkim_Tool::findRecordProblem($compare_params);

        if (empty($problem)) {
            $is_printed = Djebel_Plugin_Mailer_Dkim_Tool::println("OK: {$record_name} holds this key's record.");

            return $is_printed;
        }

        $record_text = Djebel_Plugin_Mailer_Dkim_Tool::formatRecord($record);
        Djebel_Plugin_Mailer_Dkim_Tool::stderr("Not OK: {$record_name}: {$problem}");
        Djebel_Plugin_Mailer_Dkim_Tool::println($record_text);

        return false;
    }

    /**
     * Tidies a domain name: small letters, no trailing dot and no leading www., the name an email
     * is signed for.
     * @param string $domain
     * @return string
     * @throws RuntimeException when it is not a domain name
     */
    public static function formatDomain($domain)
    {
        $domain = trim($domain, " \t\r\n.");
        $domain = strtolower($domain);

        if (strncmp($domain, 'www.', 4) == 0) {
            $domain = substr($domain, 4);
        }

        $checked_domain = filter_var($domain, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME);
        $ip_address = filter_var($domain, FILTER_VALIDATE_IP);

        if (empty($checked_domain) || !empty($ip_address) || (strpos($domain, '.') === false)) {
            throw new RuntimeException('Not a domain name, such as example.com: ' . $domain);
        }

        return $domain;
    }

    /**
     * @param string $selector
     * @return string the selector, unchanged
     * @throws RuntimeException when it can't be used in a DNS name
     */
    public static function validateSelector($selector)
    {
        // Letters, digits and _, with one dot or any dashes allowed between them.
        // Matches orb_mail_dkim, s1.mail and x; doesn't match -x, x. or a..b
        if ((strlen($selector) > 63) || !preg_match('/^\w+(?:(?:\-+|\.)\w+)*$/D', $selector)) {
            throw new RuntimeException('--selector must be letters, digits, _ and -, at most 63 of them');
        }

        return $selector;
    }

    /**
     * @return string empty when the key has no passphrase
     */
    public static function getPassphrase()
    {
        $passphrase = getenv(self::PASSPHRASE_ENV_KEY);

        // Not empty(): a passphrase of 0 would leave the key without one
        $passphrase = is_string($passphrase) ? $passphrase : '';

        return $passphrase;
    }

    /**
     * Makes sure a new key may be written to the file: it is not there yet, its folder is, and no
     * web server can hand it out.
     * @param string $key_file
     * @return string the file with its folder's real name
     * @throws RuntimeException
     */
    public static function validateNewKeyFile($key_file)
    {
        if (empty($key_file)) {
            throw new RuntimeException('--key-file is missing: name the file the private key goes in');
        }

        $key_dir = dirname($key_file);
        $real_key_dir = realpath($key_dir);

        if (empty($real_key_dir) || !is_dir($real_key_dir)) {
            throw new RuntimeException("The folder does not exist: {$key_dir}");
        }

        $web_root_dir = Djebel_Plugin_Mailer_Dkim_Tool::findWebRootDir($real_key_dir);

        if (!empty($web_root_dir)) {
            throw new RuntimeException("The key can't go under {$web_root_dir}, which looks like a folder a web server serves. Pick a folder outside it.");
        }

        $key_file_name = basename($key_file);
        $real_key_file = $real_key_dir . '/' . $key_file_name;

        // A link counts as there even when it leads nowhere: writing would follow it
        if (file_exists($real_key_file) || is_link($real_key_file)) {
            throw new RuntimeException("The file is there already and is never overwritten: {$real_key_file}");
        }

        if (!is_writable($real_key_dir)) {
            throw new RuntimeException("The folder is not writable: {$real_key_dir}");
        }

        return $real_key_file;
    }

    /**
     * The folder, or the nearest one above it, that looks like one a web server serves.
     * @param string $dir a real folder
     * @return string empty when there is none
     */
    public static function findWebRootDir($dir)
    {
        $checked_dirs = Djebel_Plugin_Mailer_Dkim_Tool::getDirsUpToRoot($dir);

        foreach ($checked_dirs as $checked_dir) {
            $dir_name = basename($checked_dir);
            $dir_name = strtolower($dir_name);

            if (in_array($dir_name, self::WEB_ROOT_NAMES)) {
                return $checked_dir;
            }

            foreach (self::WEB_ROOT_FILES as $web_root_file) {
                if (file_exists($checked_dir . '/' . $web_root_file)) {
                    return $checked_dir;
                }
            }
        }

        return '';
    }

    /**
     * The git repo the folder is in.
     * @param string $dir a real folder
     * @return string empty when it is in none
     */
    public static function findGitDir($dir)
    {
        $checked_dirs = Djebel_Plugin_Mailer_Dkim_Tool::getDirsUpToRoot($dir);

        foreach ($checked_dirs as $checked_dir) {
            // A folder in a repo, a file in a submodule
            if (file_exists($checked_dir . '/.git')) {
                return $checked_dir;
            }
        }

        return '';
    }

    /**
     * @param string $dir a real folder
     * @return array the folder, then each one above it up to the root
     */
    public static function getDirsUpToRoot($dir)
    {
        $dirs = [ $dir, ];
        $parent_dir = dirname($dir);

        // The root is its own parent
        while ($parent_dir != $dir) {
            $dirs[] = $parent_dir;
            $dir = $parent_dir;
            $parent_dir = dirname($dir);
        }

        return $dirs;
    }

    /**
     * @param string $passphrase empty for a key without one
     * @return string the new private key as PEM text
     * @throws RuntimeException
     */
    public static function generatePrivateKey($passphrase = '')
    {
        $key_config = [
            'private_key_bits' => self::KEY_BITS,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
            'digest_alg' => 'sha256',
        ];

        $key_obj = openssl_pkey_new($key_config);

        if (empty($key_obj)) {
            throw new RuntimeException('openssl could not make a key: ' . openssl_error_string());
        }

        $export_passphrase = strlen($passphrase) > 0 ? $passphrase : null;
        $private_key = '';
        $is_exported = openssl_pkey_export($key_obj, $private_key, $export_passphrase, $key_config);

        if (!$is_exported || empty($private_key)) {
            throw new RuntimeException('openssl could not export the key: ' . openssl_error_string());
        }

        return $private_key;
    }

    /**
     * Writes a new key file only its owner can read.
     * @param array $params key_file, private_key
     * @return string the file written
     * @throws RuntimeException
     */
    public static function writeKeyFile($params = [])
    {
        $key_file = $params['key_file'];
        $private_key = $params['private_key'];

        // Closed to others from the moment the file exists, not only once chmod has run
        $old_umask = umask(0077);

        try {
            // x refuses a file or a link someone made since the check
            $key_handle = fopen($key_file, 'x');
        } finally {
            umask($old_umask);
        }

        if (empty($key_handle)) {
            throw new RuntimeException("The key file could not be created: {$key_file}");
        }

        $written_len = fwrite($key_handle, $private_key);
        $is_closed = fclose($key_handle);
        $is_mode_set = chmod($key_file, 0600);

        if (!$is_closed || !$is_mode_set || ($written_len !== strlen($private_key))) {
            throw new RuntimeException("The key file was not written in full, delete it and try again: {$key_file}");
        }

        return $key_file;
    }

    /**
     * The public half of the key in a file, as it goes in the DNS record: base64 on one line.
     * @param array $params key_file, passphrase
     * @return string
     * @throws RuntimeException
     */
    public static function loadPublicKey($params = [])
    {
        $key_file = $params['key_file'];

        if (empty($key_file) || !is_file($key_file) || !is_readable($key_file)) {
            throw new RuntimeException('--key-file must name a private key file that can be read');
        }

        $private_key = file_get_contents($key_file);
        $key_obj = openssl_pkey_get_private($private_key, $params['passphrase']);

        if (empty($key_obj)) {
            throw new RuntimeException("Not a private key, or its passphrase is wrong: {$key_file}");
        }

        $key_details = openssl_pkey_get_details($key_obj);

        if (empty($key_details['rsa'])) {
            throw new RuntimeException("Not an RSA key: {$key_file}");
        }

        // The lines between BEGIN and END, joined
        $key_text = trim($key_details['key']);
        $key_lines = explode("\n", $key_text);
        $key_lines = array_slice($key_lines, 1, -1);
        $public_key = implode('', $key_lines);

        return $public_key;
    }

    /**
     * Where a domain's DKIM record goes. For blog.example.com in the zone example.com the name
     * inside the zone is orb_mail_dkim._domainkey.blog.
     * @param array $params domain, selector; zone, looked up when empty
     * @return array name; zone and zone_name, empty when the zone is not known
     * @throws RuntimeException when the domain is not in the zone
     */
    public static function buildRecordName($params = [])
    {
        $domain = $params['domain'];
        $record_name = $params['selector'] . '._domainkey.' . $domain;

        if (empty($params['zone'])) {
            $zone = Djebel_Plugin_Mailer_Dkim_Tool::findZone($domain);
        } else {
            $zone = Djebel_Plugin_Mailer_Dkim_Tool::formatDomain($params['zone']);
        }

        $zone_name = '';

        if (!empty($zone)) {
            $zone_suffix = '.' . $zone;
            $suffix_len = strlen($zone_suffix);

            if (substr($record_name, -$suffix_len) != $zone_suffix) {
                throw new RuntimeException("{$domain} is not in the zone {$zone}");
            }

            $zone_name = substr($record_name, 0, -$suffix_len);
        }

        $record = [
            'name' => $record_name,
            'zone' => $zone,
            'zone_name' => $zone_name,
        ];

        return $record;
    }

    /**
     * @param string $public_key
     * @return string the record's text
     */
    public static function buildRecordValue($public_key)
    {
        $record_value = 'v=DKIM1; k=rsa; p=' . $public_key;

        return $record_value;
    }

    /**
     * The DNS zone a domain is in: the nearest name, itself first, that has an SOA record.
     * @param string $domain
     * @return string empty when the lookup finds none, such as with no network
     */
    public static function findZone($domain)
    {
        $zone = $domain;

        // A name with no dot is a top-level domain, never the site's own zone
        while (strpos($zone, '.') !== false) {
            // The final dot stops the resolver from adding the machine's own domain
            $soa_records = dns_get_record($zone . '.', DNS_SOA);

            if (!empty($soa_records)) {
                return $zone;
            }

            $dot_pos = strpos($zone, '.');
            $zone = substr($zone, $dot_pos + 1);
        }

        return '';
    }

    /**
     * The text that tells a person what to publish.
     * @param array $record name, zone, zone_name, value
     * @return string
     */
    public static function formatRecord($record = [])
    {
        $value_parts = str_split($record['value'], self::MAX_TXT_STRING_LEN);
        $split_value = implode('" "', $value_parts);

        $record_lines = [
            '',
            'Publish this DNS record:',
            '',
            'Type:  TXT',
            'Name:  ' . $record['name'],
        ];

        if (!empty($record['zone'])) {
            $record_lines[] = "       (in the zone {$record['zone']}, most DNS panels want only: {$record['zone_name']})";
        }

        $record_lines[] = 'Value: ' . $record['value'];
        $record_lines[] = '';
        $record_lines[] = 'For a DNS panel or zone file that takes at most 255 characters in one string:';
        $record_lines[] = '"' . $split_value . '"';

        $record_text = implode("\n", $record_lines);

        return $record_text;
    }

    /**
     * The TXT records published under a name.
     * @param string $record_name
     * @return array one text per record
     * @throws RuntimeException when the lookup itself fails
     */
    public static function lookUpTxt($record_name)
    {
        $txt_records = dns_get_record($record_name . '.', DNS_TXT);

        if ($txt_records === false) {
            throw new RuntimeException("The DNS lookup failed: {$record_name}");
        }

        $txt_values = [];

        foreach ($txt_records as $txt_record) {
            if (isset($txt_record['txt'])) {
                $txt_values[] = $txt_record['txt'];
            }
        }

        return $txt_values;
    }

    /**
     * What is wrong with the published records, if anything.
     * @param array $params txt_values, the texts published under the record's name; public_key
     * @return string empty when the one record there is the key's
     */
    public static function findRecordProblem($params = [])
    {
        $txt_values = $params['txt_values'];

        if (empty($txt_values)) {
            return 'no TXT record is published, or it has not spread yet';
        }

        // Receivers may pick either of two, so an old one beside the new one breaks some checks
        if (count($txt_values) > 1) {
            return 'more than one TXT record is published, keep only the one of this key';
        }

        $txt_value = reset($txt_values);
        $tags = Djebel_Plugin_Mailer_Dkim_Tool::parseRecord($txt_value);

        if (!isset($tags['p'])) {
            return 'the TXT record is not a DKIM one, it has no p= part';
        }

        if ($tags['p'] == '') {
            return 'the record says the key was withdrawn, its p= part is empty';
        }

        if (isset($tags['v']) && ($tags['v'] != 'DKIM1')) {
            return 'the record must start with v=DKIM1';
        }

        if (isset($tags['k']) && ($tags['k'] != 'rsa')) {
            return 'the record is for another kind of key, k= must be rsa';
        }

        if ($tags['p'] !== $params['public_key']) {
            return 'the record holds another key';
        }

        return '';
    }

    /**
     * Splits a DKIM record into its tags: "v=DKIM1; p=MIG" gives v and p. Spaces are dropped, since
     * a long key may be published with some inside.
     * @param string $txt_value
     * @return array tag => value
     */
    public static function parseRecord($txt_value)
    {
        $tags = [];
        $tag_texts = explode(';', $txt_value);

        foreach ($tag_texts as $tag_text) {
            $tag_text = preg_replace('/\s+/', '', $tag_text);

            if (strpos($tag_text, '=') === false) {
                continue;
            }

            $tag_parts = explode('=', $tag_text, 2);
            $tag_name = $tag_parts[0];
            $tags[$tag_name] = $tag_parts[1];
        }

        return $tags;
    }

    /**
     * @param string $text
     * @return bool
     */
    public static function println($text)
    {
        $line = $text . "\n";
        $written_len = fwrite(STDOUT, $line);
        $is_written = $written_len === strlen($line);

        return $is_written;
    }

    /**
     * @param string $msg
     * @return bool
     */
    public static function stderr($msg)
    {
        $line = $msg . "\n";
        $written_len = fwrite(STDERR, $line);
        $is_written = $written_len === strlen($line);

        return $is_written;
    }
}
