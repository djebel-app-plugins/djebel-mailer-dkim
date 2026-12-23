=== Djebel Mailer DKIM ===
Contributors: lordspace
Tags: email, mailer, dkim, signature, dns
Requires at least: PHP 7.4
Tested up to: PHP 8.4
Stable tag: 1.0.0
License: GPLv2 or later

Signs the emails a djebel site sends with DKIM.

== Description ==

A DKIM signature lets the receiver check that an email really comes from the domain it names and
was not changed on the way. The site signs with a private key, and the public half is published in
DNS.

The plugin signs what goes out through:

* djebel-core-lib-mailer, a version that has the `app.core.lib.mailer.filter.dkim` filter
* the djebel-mailer plugin

It needs PHP's openssl extension.

== Setup ==

1. Make a key, in a folder outside the web root and outside git:

```bash
php tools/mailer_dkim.php generate --domain=example.com --key-file=/home/me/private/dkim.pem
```

The tool writes the private key to a new file only its owner can read, and prints the DNS record. It
never overwrites a file, and it refuses a folder a web server may serve. PHP on the site must be
able to read the file: run the tool as the user the site runs as.

2. Publish the DNS record it prints, a TXT record named `orb_mail_dkim._domainkey` in the zone
   example.com.

3. Check it, once DNS has it:

```bash
php tools/mailer_dkim.php check --domain=example.com --key-file=/home/me/private/dkim.pem
```

4. Only then name the key in the site's settings, so no email is signed with a key nobody can look
   up yet.

== Configuration ==

Each setting comes from the server's environment, such as the site's `.env` file, and then from
`app.ini`. The server's value wins.

```ini
; app.ini
[plugins]
djebel-mailer-dkim.private_key_file = /home/me/private/dkim.pem
```

```ini
; .env, where a key can also be given as text, on one line with \n for each line break
DJEBEL_APP_PLUGINS_DJEBEL_MAILER_DKIM_PRIVATE_KEY = "-----BEGIN PRIVATE KEY-----\nMII...\n-----END PRIVATE KEY-----"
```

| Setting under `djebel-mailer-dkim.` | Name in the environment, after `DJEBEL_APP_PLUGINS_DJEBEL_MAILER_DKIM_` | Default |
|---|---|---|
| `active` | `ACTIVE` | on; `0` leaves emails unsigned |
| `domain` | `DOMAIN` | the domain of the sender the site is set to |
| `selector` | `SELECTOR` | `orb_mail_dkim` |
| `private_key_file` | `PRIVATE_KEY_FILE` | none |
| `private_key` | `PRIVATE_KEY` | none; when set, it wins over the file |
| `passphrase` | `PASSPHRASE` | none |

* **Never put the key or its passphrase in `app.ini`:** that file is in git. Keep the key in `.env`
  or in a file outside the web root and git.
* `active = 0` in `app.ini` keeps the plugin from loading, so the environment can't switch it back
  on.
* The site's sender is `[app] lib.mailer.from_email` for the lib and
  `[plugins] djebel-mailer.from_email` for the djebel-mailer plugin.
* A leading `www.` of the domain is dropped.
* The key must be an RSA key of 1024 bits or more; the tool makes one of 2048.

== Subdomains ==

A key for example.com also signs emails from blog.example.com. To give the subdomain a key of its
own, set `djebel-mailer-dkim.domain = blog.example.com`. Its record in the zone example.com is then
named `orb_mail_dkim._domainkey.blog`; the tool prints the right name for
`--domain=blog.example.com`.

== When an email is not signed ==

An email always goes out. It goes unsigned, with the reason in the log, when:

* its From address is not at the DKIM domain or a subdomain of it
* there is no key, or openssl can't read it with the passphrase given
* the domain or the selector is not a valid name

The key is never logged.

== With the djebel-mailer plugin ==

* **djebel-mailer's own settings win:** with `djebel-mailer.dkim_domain`, `dkim_selector` and a key
  of its own set, that plugin signs with those, and this one changes nothing.
* djebel-mailer sets up its mailer once per process, before it knows an email's sender. The choice
  to sign is therefore made from `djebel-mailer.from_email`. An email sent with another `from` is
  still signed for the site's domain: the signature is valid, but it does not count for that other
  sender's domain. The lib has no such limit: it asks for each email.
* The names look alike but never mix: `djebel-mailer.dkim_domain` belongs to djebel-mailer and
  `djebel-mailer-dkim.domain` to this plugin, and `active` switches off only the plugin it is
  written under.

== Hooks ==

Filters:

* `app.plugin.mailer_dkim.options` - `active`, `domain` and `selector` as read; return only the ones
  to change. $ctx: plugin_id, params (from_email, site_from_email). The key and passphrase are not
  in it
* `app.plugin.mailer_dkim.should_sign` - return false to leave one email unsigned. $ctx: plugin_id,
  from_email, domain, selector. It runs only for an email the plugin would sign: a sender at
  another domain is refused before it
* `plugins.djebel-mailer-dkim.private_key` and `plugins.djebel-mailer-dkim.passphrase` - djebel's
  own filters for these settings, for code that keeps the key elsewhere, such as a vault. A listener
  on a wildcard that matches them hears the key too, so register none

A listener that chooses a signature earlier wins: on `app.core.lib.mailer.filter.dkim`, or by
setting `DKIM_domain` on djebel-mailer's PHPMailer object in
`app.plugins.mailer.configure_mailer` before priority 100.

== Tests ==

From a djebel-app checkout:

```bash
php tools/testing/run.php <this plugin's dir>
```

No test sends an email or asks a DNS server, and every key is made for the test and thrown away.

== Changelog ==

= 1.0.0 =
* First version
