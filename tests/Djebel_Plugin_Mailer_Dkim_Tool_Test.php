<?php
/**
 * Unit tests for Djebel_Plugin_Mailer_Dkim_Tool. No test asks a DNS server anything: the zone is
 * given, and the published records are the test's own.
 */

use PHPUnit\Framework\TestCase;

require_once dirname(__DIR__) . '/tools/class-djebel-plugin-mailer-dkim-tool.php';

class Djebel_Plugin_Mailer_Dkim_Tool_Test extends TestCase
{
    private $temp_dir = '';

    protected function setUp(): void
    {
        // The real folder: the tool names files by it, and a system's temp folder is often a link
        $temp_name = 'djebel_mailer_dkim_tool_test_' . uniqid();
        $temp_parent_dir = sys_get_temp_dir();
        $temp_parent_dir = realpath($temp_parent_dir);
        $this->temp_dir = $temp_parent_dir . '/' . $temp_name;
        $is_made = mkdir($this->temp_dir, 0700);

        $this->assertTrue($is_made, 'the test folder was made');
    }

    protected function tearDown(): void
    {
        $rm_res_obj = Dj_App_File_Util::rmdir($this->temp_dir);

        $this->assertTrue($rm_res_obj->isSuccess(), 'the test folder was removed');
    }

    /**
     * Runs one of the tool's checks and hands back the reason it refused.
     * @param array $params method, value
     * @return string empty when it did not refuse
     */
    public function getRefusal($params = [])
    {
        $method = $params['method'];
        $refusal = '';

        try {
            $checked_val = Djebel_Plugin_Mailer_Dkim_Tool::$method($params['value']);

            $this->assertNotEmpty($checked_val);
        } catch (RuntimeException $e) {
            $refusal = $e->getMessage();
        }

        return $refusal;
    }

    /**
     * Pins that the command and its options are read, and that an unknown option leads to the usage
     * text and never to a half-understood run.
     */
    public function testArgsAreRead(): void
    {
        $args = [ 'generate', '--domain=example.com', '--key-file=/keys/a=b.pem', ];
        $params = Djebel_Plugin_Mailer_Dkim_Tool::parseArgs($args);

        $this->assertSame('generate', $params['command']);
        $this->assertSame('example.com', $params['domain']);
        $this->assertSame('/keys/a=b.pem', $params['key_file']);
        $this->assertSame('orb_mail_dkim', $params['selector']);

        $unknown_args = [ 'generate', '--domian=example.com', ];
        $unknown_params = Djebel_Plugin_Mailer_Dkim_Tool::parseArgs($unknown_args);

        $this->assertSame('', $unknown_params['command']);
    }

    /**
     * Pins that a new key file is readable by its owner only and never replaces one that is there,
     * and that the record made from it holds the key's public half, with and without a passphrase.
     */
    public function testKeyFileIsPrivateAndNeverOverwritten(): void
    {
        $passphrases = [ '', 'test pass', ];

        foreach ($passphrases as $passphrase) {
            $file_name = empty($passphrase) ? 'open.pem' : 'locked.pem';
            $key_file = Djebel_Plugin_Mailer_Dkim_Tool::validateNewKeyFile($this->temp_dir . '/' . $file_name);
            $private_key = Djebel_Plugin_Mailer_Dkim_Tool::generatePrivateKey($passphrase);

            $write_params = [
                'key_file' => $key_file,
                'private_key' => $private_key,
            ];

            $written_file = Djebel_Plugin_Mailer_Dkim_Tool::writeKeyFile($write_params);
            $file_mode = fileperms($written_file) & 0777;

            $this->assertSame(0600, $file_mode);
            $this->assertStringEqualsFile($written_file, $private_key);

            $key_params = [
                'key_file' => $written_file,
                'passphrase' => $passphrase,
            ];

            $public_key = Djebel_Plugin_Mailer_Dkim_Tool::loadPublicKey($key_params);
            $public_lines = chunk_split($public_key, 64, "\n");
            $public_pem = "-----BEGIN PUBLIC KEY-----\n" . $public_lines . "-----END PUBLIC KEY-----\n";
            $key_obj = openssl_pkey_get_private($private_key, $passphrase);
            $signature = '';
            $is_signed = openssl_sign('some text', $signature, $key_obj, OPENSSL_ALGO_SHA256);
            $verify_result = openssl_verify('some text', $signature, $public_pem, OPENSSL_ALGO_SHA256);

            $this->assertTrue($is_signed);
            $this->assertSame(1, $verify_result, 'the published half fits the private one');

            $refusal_params = [ 'method' => 'validateNewKeyFile', 'value' => $written_file, ];
            $refusal = $this->getRefusal($refusal_params);

            $this->assertStringContainsString('never overwritten', $refusal);
        }
    }

    /**
     * Pins that a passphrase of 0 is used: dropping it would write the key unprotected, with nobody
     * told.
     */
    public function testPassphraseOfZeroIsKept(): void
    {
        $env_key = Djebel_Plugin_Mailer_Dkim_Tool::PASSPHRASE_ENV_KEY;
        $old_passphrase = getenv($env_key);

        try {
            putenv($env_key . '=0');
            $zero_passphrase = Djebel_Plugin_Mailer_Dkim_Tool::getPassphrase();

            putenv($env_key);
            $missing_passphrase = Djebel_Plugin_Mailer_Dkim_Tool::getPassphrase();
        } finally {
            $restored_env = $old_passphrase === false ? $env_key : $env_key . '=' . $old_passphrase;
            putenv($restored_env);
        }

        $this->assertSame('0', $zero_passphrase);
        $this->assertSame('', $missing_passphrase);

        $private_key = Djebel_Plugin_Mailer_Dkim_Tool::generatePrivateKey($zero_passphrase);

        $this->assertStringContainsString('ENCRYPTED', $private_key);
    }

    /**
     * Pins that a key never goes in a folder a web server may serve, however deep, nor through a
     * link that leads into one or a file that is a link.
     */
    public function testKeyIsRefusedUnderAWebRoot(): void
    {
        $dirs = [ '/site/public_html/private/keys', '/served/keys', '/private/keys', ];

        foreach ($dirs as $dir) {
            $is_made = mkdir($this->temp_dir . $dir, 0700, true);

            $this->assertTrue($is_made, $dir);
        }

        $index_res_obj = Dj_App_File_Util::write($this->temp_dir . '/served/index.php', '<?php');
        $is_dir_linked = symlink($this->temp_dir . '/served/keys', $this->temp_dir . '/private/linked');
        $is_file_linked = symlink($this->temp_dir . '/nowhere.pem', $this->temp_dir . '/private/keys/link.pem');

        $this->assertTrue($index_res_obj->isSuccess());
        $this->assertTrue($is_dir_linked);
        $this->assertTrue($is_file_linked);

        $refused_files = [
            '/site/public_html/dkim.pem' => 'a web server serves',
            '/site/public_html/private/keys/dkim.pem' => 'a web server serves',
            '/served/keys/dkim.pem' => 'a web server serves',
            '/private/linked/dkim.pem' => 'a web server serves',
            '/private/keys/link.pem' => 'never overwritten',
            '/missing/dkim.pem' => 'does not exist',
        ];

        foreach ($refused_files as $refused_file => $expected_text) {
            $refusal_params = [ 'method' => 'validateNewKeyFile', 'value' => $this->temp_dir . $refused_file, ];
            $refusal = $this->getRefusal($refusal_params);

            $this->assertStringContainsString($expected_text, $refusal, $refused_file);
        }

        $good_file = Djebel_Plugin_Mailer_Dkim_Tool::validateNewKeyFile($this->temp_dir . '/private/keys/dkim.pem');

        $this->assertSame($this->temp_dir . '/private/keys/dkim.pem', $good_file, 'a private folder is taken');
    }

    /**
     * Pins the record's name: for a subdomain it carries the subdomain inside the zone above it.
     */
    public function testRecordNameCarriesTheSubdomain(): void
    {
        $record_cases = [
            [ 'domain' => 'example.com', 'zone' => 'example.com', 'zone_name' => 'orb_mail_dkim._domainkey', ],
            [ 'domain' => 'blog.example.com', 'zone' => 'example.com', 'zone_name' => 'orb_mail_dkim._domainkey.blog', ],
            [ 'domain' => 'blog.example.com', 'zone' => 'blog.example.com', 'zone_name' => 'orb_mail_dkim._domainkey', ],
            [ 'domain' => 'a.b.example.co.uk', 'zone' => 'example.co.uk', 'zone_name' => 'orb_mail_dkim._domainkey.a.b', ],
        ];

        foreach ($record_cases as $record_case) {
            $record_params = [
                'domain' => $record_case['domain'],
                'selector' => 'orb_mail_dkim',
                'zone' => $record_case['zone'],
            ];

            $record = Djebel_Plugin_Mailer_Dkim_Tool::buildRecordName($record_params);

            $this->assertSame('orb_mail_dkim._domainkey.' . $record_case['domain'], $record['name']);
            $this->assertSame($record_case['zone_name'], $record['zone_name']);
        }

        $wrong_zone_params = [
            'domain' => 'blogexample.com',
            'selector' => 'x',
            'zone' => 'example.com',
        ];

        $refusal_params = [ 'method' => 'buildRecordName', 'value' => $wrong_zone_params, ];
        $refusal = $this->getRefusal($refusal_params);

        $this->assertStringContainsString('is not in the zone', $refusal);
    }

    /**
     * Pins that a domain is tidied and that what is no domain is refused.
     */
    public function testDomainIsTidiedOrRefused(): void
    {
        $domain = Djebel_Plugin_Mailer_Dkim_Tool::formatDomain(' WWW.Example.com. ');

        $this->assertSame('example.com', $domain);

        $bad_domains = [ '', 'localhost', '10.0.0.1', 'https://example.com', 'a b.com', ];

        foreach ($bad_domains as $bad_domain) {
            $refusal_params = [ 'method' => 'formatDomain', 'value' => $bad_domain, ];
            $refusal = $this->getRefusal($refusal_params);

            $this->assertStringContainsString('Not a domain name', $refusal, $bad_domain);
        }
    }

    /**
     * Pins that the tool and the plugin take the same names: a record published under a name the
     * plugin then refuses, or under another default, would leave every email unsigned.
     */
    public function testToolAndPluginAgreeOnNames(): void
    {
        $this->assertSame(Djebel_Plugin_Mailer_Dkim::DEFAULT_SELECTOR, Djebel_Plugin_Mailer_Dkim_Tool::DEFAULT_SELECTOR);

        $dkim_obj = Djebel_Plugin_Mailer_Dkim::getInstance();
        $longest_selector = str_repeat('a', 63);
        $too_long_selector = str_repeat('a', 64);
        $selectors = [ 'orb_mail_dkim', 's1.mail', 'a--b', $longest_selector, $too_long_selector, '', '-x', 'x.', 'a..b', "x\n", ];

        foreach ($selectors as $selector) {
            $refusal_params = [ 'method' => 'validateSelector', 'value' => $selector, ];
            $refusal = $this->getRefusal($refusal_params);
            $is_taken = $refusal == '';

            $this->assertSame($dkim_obj->isSelector($selector), $is_taken, $selector);
        }

        $domains = [ 'example.com', 'blog.example.co.uk', '', 'localhost', '10.0.0.1', 'a b.com', 'a_b.com', '-a.com', ];

        foreach ($domains as $domain) {
            $refusal_params = [ 'method' => 'formatDomain', 'value' => $domain, ];
            $refusal = $this->getRefusal($refusal_params);
            $is_taken = $refusal == '';

            $this->assertSame($dkim_obj->isDomain($domain), $is_taken, $domain);
        }
    }

    /**
     * Pins that a key's folder is known to be in a git repo from any depth, for a repo's .git folder
     * and a submodule's .git file alike.
     */
    public function testGitRepoIsFoundAboveTheKey(): void
    {
        $dirs = [ '/repo/.git', '/repo/conf/keys', '/submodule/keys', '/plain/keys', ];

        foreach ($dirs as $dir) {
            $is_made = mkdir($this->temp_dir . $dir, 0700, true);

            $this->assertTrue($is_made, $dir);
        }

        $git_file_res_obj = Dj_App_File_Util::write($this->temp_dir . '/submodule/.git', 'gitdir: ../x');

        $this->assertTrue($git_file_res_obj->isSuccess());

        $repo_dir = Djebel_Plugin_Mailer_Dkim_Tool::findGitDir($this->temp_dir . '/repo/conf/keys');
        $submodule_dir = Djebel_Plugin_Mailer_Dkim_Tool::findGitDir($this->temp_dir . '/submodule/keys');
        $no_repo_dir = Djebel_Plugin_Mailer_Dkim_Tool::findGitDir($this->temp_dir . '/plain/keys');

        $this->assertSame($this->temp_dir . '/repo', $repo_dir);
        $this->assertSame($this->temp_dir . '/submodule', $submodule_dir);
        $this->assertSame('', $no_repo_dir);
    }

    /**
     * Pins what the check says of each published state: only one record with this very key passes.
     */
    public function testPublishedRecordIsComparedWithTheKey(): void
    {
        $good_value = Djebel_Plugin_Mailer_Dkim_Tool::buildRecordValue('MIGkey');

        $check_cases = [
            [ 'txt_values' => [ $good_value, ], 'problem' => '', ],
            [ 'txt_values' => [ 'v=DKIM1;k=rsa;p=MIG key;', ], 'problem' => '', ],
            [ 'txt_values' => [ 'p=MIGkey', ], 'problem' => '', ],
            [ 'txt_values' => [], 'problem' => 'no TXT record', ],
            [ 'txt_values' => [ $good_value, 'v=DKIM1; p=old', ], 'problem' => 'more than one', ],
            [ 'txt_values' => [ 'v=DKIM1; p=migkey', ], 'problem' => 'another key', ],
            [ 'txt_values' => [ 'v=DKIM1; p=', ], 'problem' => 'withdrawn', ],
            [ 'txt_values' => [ 'v=spf1 a mx -all', ], 'problem' => 'not a DKIM one', ],
            [ 'txt_values' => [ 'v=DKIM1; k=ed25519; p=MIGkey', ], 'problem' => 'another kind', ],
        ];

        foreach ($check_cases as $check_case) {
            $compare_params = [
                'txt_values' => $check_case['txt_values'],
                'public_key' => 'MIGkey',
            ];

            $problem = Djebel_Plugin_Mailer_Dkim_Tool::findRecordProblem($compare_params);

            if (empty($check_case['problem'])) {
                $this->assertSame('', $problem);
            } else {
                $this->assertStringContainsString($check_case['problem'], $problem);
            }
        }
    }

    /**
     * Pins that a long value is also given in strings a TXT record can hold, joined to the same
     * text.
     */
    public function testLongValueIsAlsoPrintedSplit(): void
    {
        $public_key = str_repeat('A', 392);
        $record_value = Djebel_Plugin_Mailer_Dkim_Tool::buildRecordValue($public_key);

        $record = [
            'name' => 'x._domainkey.example.com',
            'zone' => '',
            'zone_name' => '',
            'value' => $record_value,
        ];

        $record_text = Djebel_Plugin_Mailer_Dkim_Tool::formatRecord($record);
        $record_lines = explode("\n", $record_text);
        $split_line = end($record_lines);
        $matches = [];
        $part_count = preg_match_all('/"([^"]*)"/', $split_line, $matches);
        $joined_value = implode('', $matches[1]);

        $this->assertSame(2, $part_count);
        $this->assertSame($record_value, $joined_value);
        $this->assertSame(255, strlen($matches[1][0]));
        $this->assertStringContainsString('Value: ' . $record_value, $record_text);
    }
}
