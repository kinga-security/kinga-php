# evoltecs/kinga

Kinga website security for PHP. Stops bots, password guessing, fake sign-ups and floods. Works with Laravel, CodeIgniter, Symfony, WordPress plugins or plain PHP. PHP 7.4+, needs the curl extension.

```
composer require evoltecs/kinga
```

```php
$kinga = new Kinga(getenv('KINGA_SECRET_KEY'));
$kinga->guard();   // top of every page: blocked visitors are sent to the block page

$d = $kinga->check('login', ['identifier' => $_POST['email']]);
if (!$d['allowed']) { http_response_code($kinga->statusFor($d)); exit('Please try again later.'); }
// ... check the password ...
$kinga->report($ok ? 'login_success' : 'login_failed', ['identifier' => $_POST['email']]);
```

Get a secret key at https://kinga.evoltecs.com (open your website, Connect, API keys). If Kinga cannot be reached, your website keeps working (fail open).

API reference: https://kinga.evoltecs.com/openapi.json
