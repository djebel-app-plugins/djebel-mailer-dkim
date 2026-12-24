<?php
/*
dj_plugin_name: Djebel Mailer DKIM
dj_plugin_uri: https://djebel.com/plugins/djebel-mailer-dkim
dj_description: Signs the emails a djebel site sends with DKIM
dj_version: 1.0.0
dj_load_priority: 20
dj_tags: email, mailer, dkim, signature, dns
dj_stable_version: 1.0.0
dj_min_php_ver: 7.4
dj_min_dj_app_ver: 1.0.0
dj_tested_with_dj_app_ver: 1.0.0
dj_author_name: Svetoslav Marinov (Slavi)
dj_company_name: Orbisius
dj_author_uri: https://orbisius.com
dj_text_domain: djebel-plugin-mailer-dkim
dj_license: gpl2
*/

$obj = Djebel_Plugin_Mailer_Dkim::getInstance();

Dj_App_Hooks::addFilter('app.core.lib.mailer.filter.dkim', [$obj, 'filterLibDkim']);

// Late, so a site's own listener that sets DKIM on the mailer has run and its choice stands
Dj_App_Hooks::addFilter('app.plugins.mailer.configure_mailer', [$obj, 'filterConfigureMailer'], 100);

/**
 * Decides whether an email is signed with DKIM, for which domain and with which key. The signature
 * itself is made by the PHPMailer object that sends the email. An email that can't be signed goes
 * out unsigned, with the reason in the log.
 */
class Djebel_Plugin_Mailer_Dkim
{
    const DEFAULT_SELECTOR = 'orb_mail_dkim';

    const FILTER_OPTIONS = 'app.plugin.mailer_dkim.options';
    const FILTER_SHOULD_SIGN = 'app.plugin.mailer_dkim.should_sign';

    // Bits. Receivers must not accept a signature made with a shorter RSA key (RFC 8301)
    const MIN_KEY_BITS = 1024;

    // A 4096-bit private key takes about 3 KB of text
    const MAX_KEY_FILE_SIZE = 65536;

    private $plugin_id = 'djebel-mailer-dkim';

    /**
     * Chooses the signature of one email that is about to be sent, from its From address. The key
     * is not in the answer: whoever sends the email asks key_callback for it when it signs.
     * @param array $dkim what an earlier listener chose, kept when there is any
     * @param array $ctx from_email, message, provider
     * @return array domain, selector, key_callback, or $dkim as it came to leave the email unsigned
     */
    public function filterLibDkim($dkim, $ctx = [])
    {
        if (!empty($dkim)) {
            return $dkim;
        }

        $from_email = Dj_App_Util::getField('from_email', $ctx);
        $site_from_email = Dj_App_Config::cfg('app.core.lib.mailer.from_email');

        $signer_params = [
            'from_email' => $from_email,
            'site_from_email' => $site_from_email,
        ];

        $signer = $this->getSigner($signer_params);

        if (empty($signer)) {
            return $dkim;
        }

        $signer['key_callback'] = [$this, 'getSigningKey'];

        return $signer;
    }

    /**
     * Sets the signature on a PHPMailer object that will send every email of the process. No
     * email's own sender is known yet, so the choice is made from the sender the site is set to.
     * @param \PHPMailer\PHPMailer\PHPMailer $mailer
     * @param array $ctx plugin_id
     * @return \PHPMailer\PHPMailer\PHPMailer
     */
    public function filterConfigureMailer($mailer, $ctx = [])
    {
        if (empty($mailer) || !is_object($mailer)) {
            return $mailer;
        }

        // The mailer's own settings, or another listener, chose a signature already
        if (!empty($mailer->DKIM_domain)) {
            return $mailer;
        }

        $options_obj = Dj_App_Options::getInstance();
        $site_from_email = $options_obj->get('plugins.djebel-mailer.from_email');

        $signer_params = [
            'from_email' => $site_from_email,
            'site_from_email' => $site_from_email,
        ];

        $signer = $this->getSigner($signer_params);

        if (empty($signer)) {
            return $mailer;
        }

        $key_data = $this->getSigningKey();

        if (empty($key_data)) {
            return $mailer;
        }

        $mailer->DKIM_domain = $signer['domain'];
        $mailer->DKIM_selector = $signer['selector'];
        $mailer->DKIM_passphrase = $key_data['passphrase'];
        $mailer->DKIM_private_string = $key_data['private_key'];

        return $mailer;
    }

    /**
     * The domain and selector an email is signed with. Only an email whose From address is at the
     * DKIM domain or a subdomain of it is signed: a signature for another domain does nothing for
     * the address the reader sees.
     * @param array $params from_email, the email's sender; site_from_email, the sender the site is
     *                      set to
     * @return array domain, selector; empty to leave the email unsigned, the reason being logged
     */
    public function getSigner($params = [])
    {
        $options = $this->getOptions($params);

        if (Dj_App_Util::isDisabled($options['active'])) {
            return [];
        }

        $from_email = Dj_App_Util::getField('from_email', $params);
        $domain = $options['domain'];
        $selector = $options['selector'];

        if (!$this->isDomain($domain)) {
            $log_data = [
                'email_not_signed' => 'the DKIM domain is empty or not a domain name',
                'domain' => $domain,
            ];

            Dj_App_Log::error($log_data, __METHOD__);

            return [];
        }

        if (!$this->isSelector($selector)) {
            $log_data = [
                'email_not_signed' => 'the DKIM selector is not a valid name',
                'selector' => $selector,
            ];

            Dj_App_Log::error($log_data, __METHOD__);

            return [];
        }

        $sender_params = [
            'email' => $from_email,
            'domain' => $domain,
        ];

        if (!$this->isEmailInDomain($sender_params)) {
            $from_domain = $this->getEmailDomain($from_email);

            $log_data = [
                'email_not_signed' => 'the From address is not at the DKIM domain or a subdomain of it',
                'domain' => $domain,
                'from_domain' => $from_domain,
            ];

            Dj_App_Log::warn($log_data, __METHOD__);

            return [];
        }

        $ctx = [
            'plugin_id' => $this->plugin_id,
            'from_email' => $from_email,
            'domain' => $domain,
            'selector' => $selector,
        ];

        $should_sign = Dj_App_Hooks::applyFilter(self::FILTER_SHOULD_SIGN, true, $ctx);

        if (empty($should_sign)) {
            return [];
        }

        $signer = [
            'domain' => $domain,
            'selector' => $selector,
        ];

        return $signer;
    }

    /**
     * The settings that are no secret: active, domain and selector. Each comes from the server's
     * environment, then from the site's [plugins] settings. With no domain set, it is the domain of
     * the sender the site is set to, never of one email's own sender. A leading www. is dropped.
     * @param array $params site_from_email
     * @return array active, domain, selector
     */
    public function getOptions($params = [])
    {
        $site_from_email = Dj_App_Util::getField('site_from_email', $params);

        $active = $this->getSetting('active');
        $domain = $this->getSetting('domain');
        $selector = $this->getSetting('selector');

        if (empty($domain)) {
            $domain = $this->getEmailDomain($site_from_email);
        }

        if (empty($selector)) {
            $selector = self::DEFAULT_SELECTOR;
        }

        $options = [
            'active' => $active,
            'domain' => $domain,
            'selector' => $selector,
        ];

        $ctx = [
            'plugin_id' => $this->plugin_id,
            'params' => $params,
        ];

        $filtered_options = Dj_App_Hooks::applyFilter(self::FILTER_OPTIONS, $options, $ctx);

        // Anything but an array keeps the options as read
        if (is_array($filtered_options)) {
            $options = array_merge($options, $filtered_options);
        }

        $domain = is_string($options['domain']) ? $options['domain'] : '';
        $domain = Dj_App_String_Util::trim($domain, '.');
        $domain = strtolower($domain);

        if (strncmp($domain, 'www.', 4) == 0) {
            $domain = substr($domain, 4);
        }

        $options['domain'] = $domain;

        return $options;
    }

    /**
     * One setting that is no secret, from the server's environment, such as
     * DJEBEL_APP_PLUGINS_DJEBEL_MAILER_DKIM_SELECTOR, else from the site's
     * `[plugins] djebel-mailer-dkim.selector`.
     * @param string $setting
     * @return string
     */
    public function getSetting($setting)
    {
        // The site's value is not cfg()'s fallback: cfg() keeps a fallback in the env, which would
        // pin the first value read for the rest of the process
        $setting_key = 'plugins.djebel-mailer-dkim.' . $setting;
        $setting_val = Dj_App_Config::cfg($setting_key);

        // Not empty(): active set to 0 in the environment is a value, and must win over the site's
        if (strlen($setting_val) == 0) {
            $setting_val = $this->getSiteSetting($setting);
        }

        $setting_val = Dj_App_String_Util::trim($setting_val);

        return $setting_val;
    }

    /**
     * One setting that is a secret, from the same places as getSetting(). It is not kept in the env
     * and only djebel's filter named after its key, such as plugins.djebel-mailer-dkim.private_key,
     * hears it.
     * @param string $setting
     * @return string
     */
    public function getSecretSetting($setting)
    {
        $setting_key = 'plugins.djebel-mailer-dkim.' . $setting;
        $site_val = $this->getSiteSetting($setting);
        $cfg_attribs = [ 'secret' => 1, ];
        $setting_val = Dj_App_Config::cfg($setting_key, $site_val, $cfg_attribs);
        $setting_val = is_scalar($setting_val) ? (string) $setting_val : '';

        return $setting_val;
    }

    /**
     * One of the site's own settings, `[plugins] djebel-mailer-dkim.<setting>`. Read from the
     * section, since the options' own read passes the value through filters that every setting of
     * the site goes through, and this one may be the key.
     * @param string $setting
     * @return string empty when it is not set or holds a list
     */
    public function getSiteSetting($setting)
    {
        $options_obj = Dj_App_Options::getInstance();
        $section_obj = $options_obj->getSection('plugins.djebel-mailer-dkim');
        $section = $section_obj->toArray();
        $site_val = Dj_App_Util::getField($setting, $section);
        $site_val = is_scalar($site_val) ? (string) $site_val : '';

        return $site_val;
    }

    /**
     * The private key and its passphrase, checked: openssl can read the key and it is an RSA one of
     * at least MIN_KEY_BITS, the kind PHPMailer signs with. No hook of this plugin carries it.
     * @return array private_key, passphrase; empty when there is no usable key, the reason being
     *               logged without the key
     */
    public function getSigningKey()
    {
        if (!extension_loaded('openssl')) {
            Dj_App_Log::error('Emails are not signed: PHP has no openssl extension', __METHOD__);

            return [];
        }

        $private_key = $this->loadPrivateKey();

        if (empty($private_key)) {
            return [];
        }

        $passphrase = $this->getSecretSetting('passphrase');
        $key_obj = openssl_pkey_get_private($private_key, $passphrase);

        if (empty($key_obj)) {
            Dj_App_Log::error('Emails are not signed: the DKIM private key or its passphrase is wrong', __METHOD__);

            return [];
        }

        $key_details = openssl_pkey_get_details($key_obj);
        $key_bits = Dj_App_Util::getField('bits', $key_details, 0);

        // Only an RSA key has an rsa part, and the type itself is 0 for RSA
        if (empty($key_details['rsa']) || ($key_bits < self::MIN_KEY_BITS)) {
            $log_data = [
                'emails_not_signed' => 'the DKIM key is not an RSA key or is too short',
                'key_bits' => $key_bits,
                'min_key_bits' => self::MIN_KEY_BITS,
            ];

            Dj_App_Log::error($log_data, __METHOD__);

            return [];
        }

        $key_data = [
            'private_key' => $private_key,
            'passphrase' => $passphrase,
        ];

        return $key_data;
    }

    /**
     * The private key's text, from the private_key setting, else from the file private_key_file
     * names.
     * @return string empty when there is none, the reason being logged
     */
    public function loadPrivateKey()
    {
        $private_key = $this->getSecretSetting('private_key');
        $private_key = $this->formatPrivateKey($private_key);

        if (!empty($private_key)) {
            return $private_key;
        }

        $key_file = $this->getSetting('private_key_file');

        if (empty($key_file)) {
            Dj_App_Log::error('Emails are not signed: no DKIM private key is set', __METHOD__);

            return '';
        }

        $key_file = Dj_App_File_Util::resolvePath($key_file);

        if (!is_file($key_file) || !is_readable($key_file)) {
            $log_data = [
                'emails_not_signed' => 'the DKIM private key file is missing or not readable',
                'private_key_file' => $key_file,
            ];

            Dj_App_Log::error($log_data, __METHOD__);

            return '';
        }

        $read_params = [ 'len_bytes' => self::MAX_KEY_FILE_SIZE, ];
        $read_res_obj = Dj_App_File_Util::readPartially($key_file, $read_params);
        $private_key = $read_res_obj->isSuccess() ? $read_res_obj->output : '';
        $private_key = $this->formatPrivateKey($private_key);

        if (empty($private_key)) {
            $log_data = [
                'emails_not_signed' => 'the DKIM private key file is empty or could not be read',
                'private_key_file' => $key_file,
            ];

            Dj_App_Log::error($log_data, __METHOD__);
        }

        return $private_key;
    }

    /**
     * Puts a private key's line breaks back: an environment value holds one line, so its breaks are
     * often written as a backslash and an n.
     * -----BEGIN PRIVATE KEY-----\nMIIE...\n-----END PRIVATE KEY----- becomes three lines.
     * @param string $private_key
     * @return string
     */
    public function formatPrivateKey($private_key)
    {
        // A key's text is base64, which has no backslash, so nothing of the key itself is changed
        if (strpos($private_key, '\\') !== false) {
            $written_breaks = [ '\r\n', '\n', '\r', ];
            $private_key = str_replace($written_breaks, "\n", $private_key);
        }

        $private_key = Dj_App_String_Util::trim($private_key);

        return $private_key;
    }

    /**
     * Is the address at the domain or at a subdomain of it? For example.com: me@example.com and
     * me@blog.example.com are, me@badexample.com is not.
     * @param array $params email, domain
     * @return bool
     */
    public function isEmailInDomain($params = [])
    {
        $email = Dj_App_Util::getField('email', $params);
        $domain = Dj_App_Util::getField('domain', $params);
        $email_domain = $this->getEmailDomain($email);

        if (empty($email_domain) || empty($domain)) {
            return false;
        }

        if ($email_domain == $domain) {
            return true;
        }

        // The dot keeps out a domain that only ends in the same letters
        $domain_suffix = '.' . $domain;
        $suffix_len = strlen($domain_suffix);
        $email_domain_end = substr($email_domain, -$suffix_len);
        $is_subdomain = $email_domain_end == $domain_suffix;

        return $is_subdomain;
    }

    /**
     * The domain of an email address, in small letters.
     * @param string $email
     * @return string empty when the value is no address
     */
    public function getEmailDomain($email)
    {
        if (empty($email) || !is_string($email)) {
            return '';
        }

        $at_pos = strrpos($email, '@');

        if ($at_pos === false) {
            return '';
        }

        $email_domain = substr($email, $at_pos + 1);
        $email_domain = Dj_App_String_Util::trim($email_domain, '.');
        $email_domain = strtolower($email_domain);

        return $email_domain;
    }

    /**
     * Is this a domain name DKIM can use? PHPMailer drops a bad one without a word.
     * @param string $domain
     * @return bool
     */
    public function isDomain($domain)
    {
        if (empty($domain) || (strpos($domain, '.') === false)) {
            return false;
        }

        $checked_domain = filter_var($domain, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME);
        $is_ip = filter_var($domain, FILTER_VALIDATE_IP);
        $is_domain = !empty($checked_domain) && empty($is_ip);

        return $is_domain;
    }

    /**
     * Is this a selector DKIM can use? PHPMailer drops a bad one without a word.
     * @param string $selector
     * @return bool
     */
    public function isSelector($selector)
    {
        // DNS allows 63 characters in one part of a name
        if (empty($selector) || !is_string($selector) || (strlen($selector) > 63)) {
            return false;
        }

        // Letters, digits and _, with one dot or any dashes allowed between them.
        // Matches orb_mail_dkim, s1.mail and x; doesn't match -x, x. or a..b
        $is_match = preg_match('/^\w+(?:(?:\-+|\.)\w+)*$/D', $selector);
        $is_selector = !empty($is_match);

        return $is_selector;
    }

    /**
     * The one instance; it keeps no state between emails.
     * @return static
     */
    public static function getInstance()
    {
        static $instance = null;

        if (is_null($instance)) {
            $instance = new static();
        }

        return $instance;
    }
}
