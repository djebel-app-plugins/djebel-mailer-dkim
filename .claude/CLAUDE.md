# djebel-mailer-dkim Plugin

Decides whether an email is signed with DKIM, for which domain and with which key. The PHPMailer of
the mailer that sends the email makes the signature. Settings, hooks and setup are in `readme.txt`.

## The two ways in

| Mailer | Hook | What the plugin returns |
|---|---|---|
| djebel-core-lib-mailer | `app.core.lib.mailer.filter.dkim`, for each email and provider | domain, selector and `key_callback`; the lib calls it when it signs |
| djebel-mailer plugin | `app.plugins.mailer.configure_mailer`, once per process, at priority 100 | the PHPMailer object with its DKIM fields set |

Both go through `getSigner()` (should this sender be signed?) and `getSigningKey()` (a checked key).
A new rule goes in one of those two, never in the two listeners.

## Rules

- **The key and passphrase never go through a hook of this plugin, a `$ctx` or a log line.** They
  are read with `cfg()`'s `secret` attribute, where they are used. The site's own value is read from
  the settings section, since `get()` passes it through filters every setting goes through.
- **A key is checked before PHPMailer gets it.** PHPMailer signs with a key it can't read by sending
  an empty signature, which counts as a failed one.
- **The default domain is the site's sender, never the message's.** With the message's own, any
  From address would be signed for its own domain, with a key that domain never published.
- **The From rule returns before `should_sign` runs,** so no listener can sign for another domain.
- **No `i=` tag:** the domain alone is what receivers compare.
- **`djebel-mailer-dkim.*` and `djebel-mailer.*` are two sections.** In the environment
  `DJEBEL_APP_PLUGINS_DJEBEL_MAILER_DKIM_DOMAIN` could be read as either plugin's setting, but
  djebel-mailer reads none of its settings from the environment. If it ever does, the two clash.
- **The tool in `tools/` loads no framework** and refuses to run outside the command line; the
  folder's `.htaccess` denies it too.
