<?php
/**
 * Unit tests for Djebel_Plugin_Mailer_Dkim. The shared test runner has loaded the framework and the
 * plugin by the time this runs. No test sends an email, and every key is made for one test and
 * never kept.
 */

use PHPUnit\Framework\TestCase;

class Djebel_Plugin_Mailer_Dkim_Test extends TestCase
{
    const LIB_FILTER = 'app.core.lib.mailer.filter.dkim';

    const MAILER_FILTER = 'app.plugins.mailer.configure_mailer';

    const ENV_PREFIX = 'DJEBEL_APP_PLUGINS_DJEBEL_MAILER_DKIM_';

    const SETTINGS = [ 'active', 'domain', 'selector', 'private_key', 'private_key_file', 'passphrase', ];

    private $original_options = [];
    private $recorded_vals = [];
    private $backup_env = [];
    private $temp_dir = '';

    protected function setUp(): void
    {
        $options_obj = Dj_App_Options::getInstance();
        $this->original_options = $options_obj->getAll();
        $this->recorded_vals = [];
        $this->backup_env = [];
        $temp_dir_params = [ 'prefix' => 'djebel_mailer_dkim_test', 'ext' => '', ];
        $this->temp_dir = Dj_App_File_Util::generateTempFile($temp_dir_params);

        foreach (self::SETTINGS as $setting) {
            $env_key = self::ENV_PREFIX . strtoupper($setting);
            $this->backup_env[$env_key] = getenv($env_key);
            Dj_App_Env::set($env_key, null);
        }

        $cleared_count = $this->clearKeptSettings();

        $this->assertSame(count(self::SETTINGS), $cleared_count);
    }

    protected function tearDown(): void
    {
        $options_obj = Dj_App_Options::getInstance();
        $options_obj->setData($this->original_options);

        foreach ($this->backup_env as $env_key => $env_val) {
            $restored_val = $env_val === false ? null : $env_val;
            Dj_App_Env::set($env_key, $restored_val);
        }

        $cleared_count = $this->clearKeptSettings();
        $rm_res_obj = Dj_App_File_Util::rmdir($this->temp_dir);

        $this->assertSame(count(self::SETTINGS), $cleared_count);
        $this->assertTrue($rm_res_obj->isSuccess(), 'the test files were removed');
    }

    /**
     * Drops what cfg() kept in the env under a setting's own key, which the next test would read.
     * @return int how many settings were cleared
     */
    public function clearKeptSettings()
    {
        $clear_attribs = [ 'override' => 1, ];
        $cleared_count = 0;

        foreach (self::SETTINGS as $setting) {
            Dj_App_Config::cfg('plugins.djebel-mailer-dkim.' . $setting, '', $clear_attribs);
            $cleared_count++;
        }

        return $cleared_count;
    }

    /**
     * Makes a private key for one test.
     * @param array $params bits, default 1024, quick to make; type, default OPENSSL_KEYTYPE_RSA;
     *                      passphrase
     * @return string PEM text
     */
    public function createPrivateKey($params = [])
    {
        $key_bits = Dj_App_Util::getField('bits', $params, 1024);
        $key_type = Dj_App_Util::getField('type', $params, OPENSSL_KEYTYPE_RSA);
        $passphrase = Dj_App_Util::getField('passphrase', $params);
        $export_passphrase = empty($passphrase) ? null : $passphrase;

        $key_config = [
            'private_key_bits' => $key_bits,
            'private_key_type' => $key_type,
        ];

        $key_obj = openssl_pkey_new($key_config);
        $private_key = '';
        $is_exported = openssl_pkey_export($key_obj, $private_key, $export_passphrase);

        $this->assertTrue($is_exported, 'the test key was made');

        $private_key = Dj_App_String_Util::trim($private_key);

        return $private_key;
    }

    /**
     * Writes a file the test's end deletes.
     * @param array $params name, content
     * @return string the file
     */
    public function createTempFile($params = [])
    {
        $temp_file = $this->temp_dir . '/' . $params['name'];
        $write_res_obj = Dj_App_File_Util::write($temp_file, $params['content']);

        $this->assertTrue($write_res_obj->isSuccess(), 'the test file was written');

        return $temp_file;
    }

    /**
     * Sets the site's options: the plugin's settings and the sender of both mailers.
     * @param array $params settings: the plugin's; from_email, default site@example.com
     * @return array the options the site now has
     */
    public function setSiteOptions($params = [])
    {
        $settings = Dj_App_Util::getField('settings', $params, []);
        $from_email = Dj_App_Util::getField('from_email', $params, 'site@example.com');

        $site_options = [
            'app' => [
                'lib' => [
                    'mailer' => [
                        'from_email' => $from_email,
                    ],
                ],
            ],
            'plugins' => [
                'djebel_mailer' => [
                    'from_email' => $from_email,
                ],
                'djebel_mailer_dkim' => $settings,
            ],
        ];

        $options_obj = Dj_App_Options::getInstance();
        $options_obj->setData($site_options);
        $stored_options = $options_obj->getAll();

        $this->assertSame($site_options, $stored_options, 'the site has its options');

        return $stored_options;
    }

    /**
     * Sets the site's options from a settings file, as a site writes it.
     * @param string $ini_text
     * @return array the options the site now has
     */
    public function setSiteOptionsFromIni($ini_text)
    {
        $file_params = [ 'name' => 'app.ini', 'content' => $ini_text, ];
        $ini_file = $this->createTempFile($file_params);
        $options_obj = Dj_App_Options::getInstance();
        $site_options = $options_obj->parseIniFile($ini_file);
        $options_obj->setData($site_options);

        $this->assertNotEmpty($site_options, 'the settings file was read');

        return $site_options;
    }

    /**
     * Asks the plugin, through the hook, how to sign an email from an address.
     * @param string $from_email
     * @return array
     */
    public function getLibDkim($from_email)
    {
        $ctx = [ 'from_email' => $from_email, ];
        $dkim = Dj_App_Hooks::applyFilter(self::LIB_FILTER, [], $ctx);

        return $dkim;
    }

    /**
     * Keeps each value a hook handed over, for the test to read.
     */
    public function filterRecordVal($cur_val, $ctx = [])
    {
        $this->recorded_vals[] = $cur_val;
        $this->recorded_vals[] = $ctx;

        return $cur_val;
    }

    public function filterRefuseToSign($should_sign, $ctx = [])
    {
        return false;
    }

    public function filterChangeSelector($options, $ctx = [])
    {
        $changed_options = [ 'selector' => 'from_listener', ];

        return $changed_options;
    }

    public function filterKeyFromVault($private_key, $ctx = [])
    {
        return 'vault key';
    }

    /**
     * Pins which senders are signed: the DKIM domain and its subdomains, in any letter case, and
     * never a domain that only ends in the same letters.
     */
    public function testOnlyTheDomainAndItsSubdomainsAreSigned(): void
    {
        $this->setSiteOptions();

        $signed_emails = [ 'me@example.com', 'me@EXAMPLE.com', 'me@blog.example.com', 'me@www.example.com', ];

        foreach ($signed_emails as $signed_email) {
            $dkim = $this->getLibDkim($signed_email);

            $this->assertSame('example.com', $dkim['domain'], $signed_email);
            $this->assertSame('orb_mail_dkim', $dkim['selector'], $signed_email);
            $this->assertTrue(is_callable($dkim['key_callback']), $signed_email);
            $this->assertCount(3, $dkim, 'the key itself is not in the answer');
        }

        $unsigned_emails = [ 'me@gmail.com', 'me@badexample.com', 'me@example.com.evil.org', 'me@com', 'example.com', '', ];

        foreach ($unsigned_emails as $unsigned_email) {
            $dkim = $this->getLibDkim($unsigned_email);

            $this->assertEmpty($dkim, $unsigned_email);
        }
    }

    /**
     * Pins the default domain, the site's sender without www., and that a set one is used instead:
     * with a subdomain set, the domain above it is not signed.
     */
    public function testDomainComesFromTheSettingThenTheSiteSender(): void
    {
        $www_params = [ 'from_email' => 'site@www.example.com', ];
        $this->setSiteOptions($www_params);
        $www_dkim = $this->getLibDkim('site@www.example.com');

        $this->assertSame('example.com', $www_dkim['domain']);

        $blog_params = [
            'settings' => [ 'domain' => 'Blog.Example.com.', ],
        ];

        $this->setSiteOptions($blog_params);
        $blog_dkim = $this->getLibDkim('me@blog.example.com');
        $apex_dkim = $this->getLibDkim('me@example.com');

        $this->assertSame('blog.example.com', $blog_dkim['domain']);
        $this->assertEmpty($apex_dkim, 'the domain above it is not its subdomain');
    }

    /**
     * Pins that a domain or selector PHPMailer would drop without a word leaves the email unsigned
     * here, where the reason is logged.
     */
    public function testBadDomainOrSelectorIsNotUsed(): void
    {
        // Senders at the bad domain itself, so nothing but the domain's own check refuses them
        $bad_domains = [ 'localhost', '10.0.0.1', "example.com\r\nx: y", 'exa mple.com', '-example.com', ];

        foreach ($bad_domains as $bad_domain) {
            $option_params = [
                'settings' => [ 'domain' => $bad_domain, ],
            ];

            $this->setSiteOptions($option_params);
            $dkim = $this->getLibDkim('me@' . $bad_domain);

            $this->assertEmpty($dkim, $bad_domain);
        }

        $bad_settings = [
            [ 'selector' => 'a b', ],
            [ 'selector' => '-x', ],
            [ 'selector' => 'a..b', ],
            [ 'selector' => "x\n;d=evil.org", ],
        ];

        foreach ($bad_settings as $settings) {
            $option_params = [ 'settings' => $settings, ];
            $this->setSiteOptions($option_params);
            $dkim = $this->getLibDkim('me@example.com');
            $case_text = print_r($settings, true);

            $this->assertEmpty($dkim, $case_text);
        }

        $dkim_obj = Djebel_Plugin_Mailer_Dkim::getInstance();
        $good_selectors = [ 'x', 's1.mail', 'orb_mail_dkim', 'a--b', ];

        foreach ($good_selectors as $selector) {
            $this->assertTrue($dkim_obj->isSelector($selector), $selector);
        }
    }

    /**
     * Pins that the server's environment wins over the site's settings.
     */
    public function testServerSettingsWinOverTheSites(): void
    {
        $option_params = [
            'settings' => [ 'selector' => 'from_site', ],
        ];

        $this->setSiteOptions($option_params);
        $site_dkim = $this->getLibDkim('me@example.com');

        Dj_App_Env::set(self::ENV_PREFIX . 'SELECTOR', 'from_server');
        $server_dkim = $this->getLibDkim('me@example.com');

        $this->assertSame('from_site', $site_dkim['selector']);
        $this->assertSame('from_server', $server_dkim['selector']);
    }

    /**
     * Pins that a 0 on the server switches signing off even when the site switches it on: 0 is a
     * value, not a missing setting.
     */
    public function testServerZeroWinsOverTheSitesActive(): void
    {
        $option_params = [
            'settings' => [ 'active' => '1', ],
        ];

        $this->setSiteOptions($option_params);
        $on_dkim = $this->getLibDkim('me@example.com');

        Dj_App_Env::set(self::ENV_PREFIX . 'ACTIVE', '0');
        $off_dkim = $this->getLibDkim('me@example.com');

        $this->assertNotEmpty($on_dkim);
        $this->assertEmpty($off_dkim);
    }

    /**
     * Pins the three ways to leave emails unsigned on purpose: the site's setting, the server's and
     * a listener.
     */
    public function testSigningCanBeSwitchedOff(): void
    {
        $off_params = [
            'settings' => [ 'active' => '0', ],
        ];

        $this->setSiteOptions($off_params);
        $site_off_dkim = $this->getLibDkim('me@example.com');

        $this->setSiteOptions();
        $on_dkim = $this->getLibDkim('me@example.com');

        Dj_App_Hooks::addFilter(Djebel_Plugin_Mailer_Dkim::FILTER_SHOULD_SIGN, [$this, 'filterRefuseToSign']);

        try {
            $refused_dkim = $this->getLibDkim('me@example.com');
        } finally {
            $is_removed = Dj_App_Hooks::removeFilter(Djebel_Plugin_Mailer_Dkim::FILTER_SHOULD_SIGN, [$this, 'filterRefuseToSign']);
        }

        Dj_App_Env::set(self::ENV_PREFIX . 'ACTIVE', 'off');
        $server_off_dkim = $this->getLibDkim('me@example.com');

        $this->assertTrue($is_removed, 'the listener came off');
        $this->assertNotEmpty($on_dkim, 'on is the default');
        $this->assertEmpty($site_off_dkim);
        $this->assertEmpty($refused_dkim);
        $this->assertEmpty($server_off_dkim);
    }

    /**
     * Pins that a listener of the options filter can return only the option it changes.
     */
    public function testOptionsListenerChangesOneOption(): void
    {
        $this->setSiteOptions();
        Dj_App_Hooks::addFilter(Djebel_Plugin_Mailer_Dkim::FILTER_OPTIONS, [$this, 'filterChangeSelector']);

        try {
            $dkim = $this->getLibDkim('me@example.com');
        } finally {
            $is_removed = Dj_App_Hooks::removeFilter(Djebel_Plugin_Mailer_Dkim::FILTER_OPTIONS, [$this, 'filterChangeSelector']);
        }

        $this->assertTrue($is_removed, 'the listener came off');
        $this->assertSame('from_listener', $dkim['selector']);
        $this->assertSame('example.com', $dkim['domain']);
    }

    /**
     * Pins that what an earlier listener chose is kept.
     */
    public function testAnEarlierListenersChoiceIsKept(): void
    {
        $this->setSiteOptions();
        $dkim_obj = Djebel_Plugin_Mailer_Dkim::getInstance();
        $earlier_dkim = [ 'domain' => 'other.example.org', ];
        $ctx = [ 'from_email' => 'me@example.com', ];
        $dkim = $dkim_obj->filterLibDkim($earlier_dkim, $ctx);

        $this->assertSame($earlier_dkim, $dkim);
    }

    /**
     * Pins every way a key can be given: as text, as one line whose breaks are written \n, in a
     * file, and with a passphrase; text wins over a file.
     */
    public function testKeyIsReadFromTextOrAFile(): void
    {
        $dkim_obj = Djebel_Plugin_Mailer_Dkim::getInstance();
        $private_key = $this->createPrivateKey();
        $one_line_key = str_replace("\n", '\n', $private_key);

        $this->assertStringNotContainsString("\n", $one_line_key);

        $this->setSiteOptions();
        Dj_App_Env::set(self::ENV_PREFIX . 'PRIVATE_KEY', $one_line_key);
        $env_key_data = $dkim_obj->getSigningKey();
        Dj_App_Env::set(self::ENV_PREFIX . 'PRIVATE_KEY', null);

        $this->assertSame($private_key, $env_key_data['private_key'], 'one line in the env');

        $passphrase_params = [ 'passphrase' => 'test pass', ];
        $locked_key = $this->createPrivateKey($passphrase_params);
        $file_params = [ 'name' => 'dkim.pem', 'content' => $locked_key . "\n", ];
        $key_file = $this->createTempFile($file_params);

        $key_file_params = [
            'settings' => [ 'private_key_file' => $key_file, 'passphrase' => 'test pass', ],
        ];

        $this->setSiteOptions($key_file_params);
        $file_key_data = $dkim_obj->getSigningKey();

        $this->assertSame($locked_key, $file_key_data['private_key'], 'from the file');
        $this->assertSame('test pass', $file_key_data['passphrase']);

        $both_params = [
            'settings' => [ 'private_key' => $private_key, 'private_key_file' => $key_file, ],
        ];

        $this->setSiteOptions($both_params);
        $both_key_data = $dkim_obj->getSigningKey();

        $this->assertSame($private_key, $both_key_data['private_key'], 'the text wins');
    }

    /**
     * Pins that a key PHPMailer can't sign with is never handed over: it would send an empty
     * signature, which receivers count as a failed one.
     */
    public function testUnusableKeyIsNeverHandedOver(): void
    {
        $dkim_obj = Djebel_Plugin_Mailer_Dkim::getInstance();
        $good_key = $this->createPrivateKey();
        $cut_key = substr($good_key, 0, 200);
        // As long as a good one, so only its kind is wrong
        $dsa_params = [ 'type' => OPENSSL_KEYTYPE_DSA, ];
        $dsa_key = $this->createPrivateKey($dsa_params);
        $short_params = [ 'bits' => 512, ];
        $short_key = $this->createPrivateKey($short_params);
        $locked_params = [ 'passphrase' => 'test pass', ];
        $locked_key = $this->createPrivateKey($locked_params);
        $file_params = [ 'name' => 'blank.pem', 'content' => "\n", ];
        $blank_file = $this->createTempFile($file_params);

        $bad_cases = [
            'no key' => [],
            'not a key' => [ 'private_key' => 'not a key', ],
            'a key cut short' => [ 'private_key' => $cut_key, ],
            'not RSA' => [ 'private_key' => $dsa_key, ],
            'too short' => [ 'private_key' => $short_key, ],
            'no passphrase' => [ 'private_key' => $locked_key, ],
            'wrong passphrase' => [ 'private_key' => $locked_key, 'passphrase' => 'wrong', ],
            'a list' => [ 'private_key' => [ $good_key, ], ],
            'missing file' => [ 'private_key_file' => $blank_file . '_missing', ],
            'blank file' => [ 'private_key_file' => $blank_file, ],
        ];

        foreach ($bad_cases as $case_name => $settings) {
            $option_params = [ 'settings' => $settings, ];
            $this->setSiteOptions($option_params);
            $key_data = $dkim_obj->getSigningKey();

            $this->assertSame([], $key_data, $case_name);
        }
    }

    /**
     * Pins that the key and its passphrase reach no hook every setting goes through, none of the
     * plugin's own and no env entry.
     */
    public function testSecretsReachNoSharedHook(): void
    {
        $key_params = [ 'passphrase' => 'test pass 456', ];
        $private_key = $this->createPrivateKey($key_params);

        $option_params = [
            'settings' => [ 'private_key' => $private_key, 'passphrase' => 'test pass 456', ],
        ];

        $this->setSiteOptions($option_params);

        $shared_filters = [
            'app.core.cfg',
            'app.core.filter.option',
            Djebel_Plugin_Mailer_Dkim::FILTER_OPTIONS,
            Djebel_Plugin_Mailer_Dkim::FILTER_SHOULD_SIGN,
            self::LIB_FILTER,
        ];

        // Late, so the recorder sees the plugin's own answer too
        foreach ($shared_filters as $shared_filter) {
            Dj_App_Hooks::addFilter($shared_filter, [$this, 'filterRecordVal'], 200);
        }

        $removed_count = 0;

        try {
            $dkim = $this->getLibDkim('me@example.com');
            $key_data = call_user_func($dkim['key_callback']);
        } finally {
            foreach ($shared_filters as $shared_filter) {
                $is_removed = Dj_App_Hooks::removeFilter($shared_filter, [$this, 'filterRecordVal'], 200);
                $removed_count += $is_removed ? 1 : 0;
            }
        }

        $recorded_text = print_r($this->recorded_vals, true);
        $env_vars = getenv();
        $env_text = print_r($env_vars, true);

        $this->assertSame(5, $removed_count, 'the recorders came off');
        $this->assertSame($private_key, $key_data['private_key'], 'the key was read');
        $this->assertStringContainsString('orb_mail_dkim', $recorded_text, 'the hooks were heard');
        $this->assertStringNotContainsString('PRIVATE KEY-----', $recorded_text);
        $this->assertStringNotContainsString('test pass 456', $recorded_text);
        $this->assertStringNotContainsString('PRIVATE KEY-----', $env_text);
        $this->assertStringNotContainsString('test pass 456', $env_text);
    }

    /**
     * Pins that code which keeps the key elsewhere supplies it through the filter named after it.
     */
    public function testKeyCanComeFromItsOwnFilter(): void
    {
        $this->setSiteOptions();
        $dkim_obj = Djebel_Plugin_Mailer_Dkim::getInstance();
        Dj_App_Hooks::addFilter('plugins.djebel-mailer-dkim.private_key', [$this, 'filterKeyFromVault']);

        try {
            $vault_key = $dkim_obj->loadPrivateKey();
        } finally {
            $is_removed = Dj_App_Hooks::removeFilter('plugins.djebel-mailer-dkim.private_key', [$this, 'filterKeyFromVault']);
        }

        $this->assertTrue($is_removed, 'the vault listener came off');
        $this->assertSame('vault key', $vault_key);
    }

    /**
     * Pins that the mailer plugin's PHPMailer gets the site's signature, and that nothing of it is
     * changed when a signature is chosen already, the sender is elsewhere or the key is broken.
     */
    public function testMailerPluginsObjectIsSetUp(): void
    {
        $private_key = $this->createPrivateKey();

        $option_params = [
            'settings' => [ 'private_key' => $private_key, 'selector' => 's1', ],
        ];

        $this->setSiteOptions($option_params);

        $mailer = (object) [ 'DKIM_domain' => '', ];
        $mailer = Dj_App_Hooks::applyFilter(self::MAILER_FILTER, $mailer);

        $this->assertSame('example.com', $mailer->DKIM_domain);
        $this->assertSame('s1', $mailer->DKIM_selector);
        $this->assertSame($private_key, $mailer->DKIM_private_string);
        $this->assertSame('', $mailer->DKIM_passphrase);

        $chosen_mailer = (object) [ 'DKIM_domain' => 'chosen.example.org', ];
        $chosen_mailer = Dj_App_Hooks::applyFilter(self::MAILER_FILTER, $chosen_mailer);
        $chosen_vals = (array) $chosen_mailer;

        $this->assertCount(1, $chosen_vals, "the mailer's own settings win");

        $unsigned_cases = [
            'another domain' => [ 'private_key' => $private_key, 'domain' => 'example.org', ],
            'a broken key' => [ 'private_key' => 'not a key', ],
            'switched off' => [ 'private_key' => $private_key, 'active' => 'no', ],
        ];

        foreach ($unsigned_cases as $case_name => $settings) {
            $case_params = [ 'settings' => $settings, ];
            $this->setSiteOptions($case_params);

            $unsigned_mailer = (object) [ 'DKIM_domain' => '', ];
            $unsigned_mailer = Dj_App_Hooks::applyFilter(self::MAILER_FILTER, $unsigned_mailer);
            $unsigned_vals = (array) $unsigned_mailer;

            $this->assertCount(1, $unsigned_vals, $case_name);
        }
    }

    /**
     * Pins that this plugin and the mailer plugin, whose name its own starts with, never read each
     * other's settings or on/off switch.
     */
    public function testSettingsNeverMixWithTheMailerPlugins(): void
    {
        $ini_lines = [
            '[app]',
            'lib.mailer.from_email = site@example.com',
            '[plugins]',
            'djebel-mailer.active = 0',
            'djebel-mailer.from_email = site@example.com',
            'djebel-mailer.dkim_domain = mailer.example.org',
            'djebel-mailer.dkim_selector = mailer_selector',
            'djebel-mailer.selector = stray_selector',
            'djebel-mailer-dkim.selector = own_selector',
        ];

        $ini_text = implode("\n", $ini_lines);
        $this->setSiteOptionsFromIni($ini_text);

        $dkim = $this->getLibDkim('me@example.com');
        $options_obj = Dj_App_Options::getInstance();
        $mailer_section_obj = $options_obj->getSection('plugins.djebel-mailer');
        $mailer_section = $mailer_section_obj->toArray();
        $switched_off_plugins = Dj_App_Plugins::getSwitchedOffPlugins();

        $this->assertSame('own_selector', $dkim['selector']);
        $this->assertSame('example.com', $dkim['domain'], "the mailer's dkim_domain is not this plugin's");
        $this->assertCount(5, $mailer_section, 'the mailer sees only its own five settings');
        $this->assertSame('stray_selector', $mailer_section['selector']);
        $this->assertArrayHasKey('djebel_mailer', $switched_off_plugins);
        $this->assertArrayNotHasKey('djebel_mailer_dkim', $switched_off_plugins, "the mailer's switch is not this plugin's");

        $dkim_off_lines = [
            '[plugins]',
            'djebel-mailer.from_email = site@example.com',
            'djebel-mailer-dkim.active = 0',
        ];

        $dkim_off_text = implode("\n", $dkim_off_lines);
        $this->setSiteOptionsFromIni($dkim_off_text);
        $switched_off_plugins = Dj_App_Plugins::getSwitchedOffPlugins();

        $this->assertArrayHasKey('djebel_mailer_dkim', $switched_off_plugins);
        $this->assertArrayNotHasKey('djebel_mailer', $switched_off_plugins, "this plugin's switch is not the mailer's");
    }
}
