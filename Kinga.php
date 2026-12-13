<?php
/**
 * Kinga - PHP SDK (Level 2 server integration). PHP 7.4+, needs the curl extension.
 * Works with plain PHP, Laravel, WordPress plugins, CodeIgniter, Symfony.
 *
 *   require 'Kinga.php';
 *   $shield = new Kinga(getenv('KINGA_SECRET_KEY'), 'https://YOUR-KINGA-ADDRESS');
 *
 *   // before a sensitive action
 *   $d = $shield->check('login', ['identifier' => $_POST['email']]);
 *   if (!$d['allowed']) { http_response_code($shield->statusFor($d)); exit(htmlspecialchars($d['explanation'] ?? 'Blocked')); }
 *
 *   // after the action
 *   $shield->report($ok ? 'login_success' : 'login_failed', ['identifier' => $_POST['email']]);
 */
class Kinga
{
    private $secretKey;
    private $baseUrl;
    private $timeout;
    private $failOpen;
    private const SENSITIVE = '/pass(word|wd)?|secret|token|otp|pin|cvv|cvc|card|iban|ssn|api[_-]?key|kinga_hp_website|evt_hp_website/i';

    public function __construct(string $secretKey, string $baseUrl = 'https://kinga.evoltecs.com', float $timeoutSeconds = 2.5, bool $failOpen = true)
    {
        if (strpos($secretKey, 'sk_') !== 0) {
            throw new InvalidArgumentException('Kinga: a secret key (sk_...) is required');
        }
        $this->secretKey = $secretKey;
        $this->baseUrl = rtrim($baseUrl, '/');
        $this->timeout = $timeoutSeconds;
        $this->failOpen = $failOpen;
    }

    /** Visitor IP. Override if your site is behind a trusted proxy/CDN. */
    public function clientIp(): string
    {
        return $_SERVER['REMOTE_ADDR'] ?? '';
    }

    private function stripSensitive($data, int $depth = 0)
    {
        if (!is_array($data) || $depth > 4) return null;
        $out = [];
        $n = 0;
        foreach ($data as $k => $v) {
            if ($n++ >= 60) break;
            if (preg_match(self::SENSITIVE, (string)$k) || $k === 'kinga_token' || $k === 'evt_token') continue;
            $out[$k] = is_array($v) ? $this->stripSensitive($v, $depth + 1) : substr((string)$v, 0, 4000);
        }
        return $out;
    }

    private function context(array $fields): array
    {
        $base = [
            'ip' => $this->clientIp(),
            'userAgent' => $_SERVER['HTTP_USER_AGENT'] ?? '',
            'endpoint' => $_SERVER['REQUEST_URI'] ?? null,
            'method' => $_SERVER['REQUEST_METHOD'] ?? null,
            'sessionId' => session_status() === PHP_SESSION_ACTIVE ? session_id() : null,
            'clientToken' => $_POST['kinga_token'] ?? $_POST['evt_token'] ?? $_SERVER['HTTP_X_KINGA_TOKEN'] ?? null,
            'input' => $this->stripSensitive(array_merge($_GET, $_POST)),
        ];
        return array_filter(array_merge($base, $fields), function ($v) { return $v !== null; });
    }

    /** Language/framework versions, so the platform can warn about outdated PHP, Laravel or WordPress. */
    private function runtime(): array
    {
        $rt = ['language' => 'php', 'version' => PHP_VERSION];
        if (class_exists('Illuminate\\Foundation\\Application') && defined('Illuminate\\Foundation\\Application::VERSION')) {
            $rt['framework'] = 'laravel';
            $rt['frameworkVersion'] = constant('Illuminate\\Foundation\\Application::VERSION');
        } elseif (function_exists('get_bloginfo')) {
            $rt['framework'] = 'wordpress';
            $rt['frameworkVersion'] = get_bloginfo('version');
        }
        return $rt;
    }

    private function request(string $method, string $path, ?array $body = null): array
    {
        if ($body !== null) $body['runtime'] = $this->runtime();
        $ch = curl_init($this->baseUrl . $path);
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT_MS => (int)($this->timeout * 1000),
            CURLOPT_HTTPHEADER => ['Authorization: Bearer ' . $this->secretKey, 'Content-Type: application/json'],
            CURLOPT_SSL_VERIFYPEER => true,
        ]);
        if ($body !== null) curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($body));
        $raw = curl_exec($ch);
        $status = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        if ($raw === false || $status === 0) throw new RuntimeException('Security platform unreachable');
        $json = json_decode($raw, true) ?: [];
        if ($status >= 400) {
            $e = new RuntimeException($json['message'] ?? "Security API error $status", $status);
            throw $e;
        }
        return $json;
    }

    /** Ask for a decision before a sensitive action. */
    public function check(string $event, array $fields = []): array
    {
        try {
            return $this->request('POST', '/api/v1/check', array_merge(['event' => $event], $this->context($fields)));
        } catch (RuntimeException $e) {
            if (in_array($e->getCode(), [400, 401], true)) throw $e;
            return $this->failOpen
                ? ['allowed' => true, 'action' => 'allow', 'risk' => 'unknown', 'degraded' => true, 'explanation' => 'Security platform unreachable - failed open']
                : ['allowed' => false, 'action' => 'block', 'risk' => 'unknown', 'degraded' => true, 'explanation' => 'Security platform unreachable'];
        }
    }

    /** Report an outcome: login_failed, login_success, registration_success, not_found, authz_denied, resource_access. */
    public function report(string $event, array $fields = []): void
    {
        $ctx = $this->context($fields);
        unset($ctx['clientToken']); // single-use tokens are kept for check()
        try { $this->request('POST', '/api/v1/events', array_merge(['event' => $event], $ctx)); } catch (Throwable $e) { /* never break the site */ }
    }

    /**
     * Call once at the top of every page (before any output). Blocked visitors are sent to the
     * block page (or your own page) and the script stops; visitors who are too fast get a 429.
     */
    public function guard(): void
    {
        $d = $this->check('request', []);
        if ($d['allowed'] ?? true) return;
        if (($d['action'] ?? '') === 'block' && empty($d['degraded'])) {
            header('Cache-Control: no-store');
            if (!empty($d['blockPage']) && preg_match('#^https?://#', $d['blockPage'])) { header('Location: ' . $d['blockPage'], true, 302); exit; }
            http_response_code(403); exit('Access denied for security reasons.');
        }
        if (($d['action'] ?? '') === 'rate_limit') {
            if (!empty($d['retryAfter'])) header('Retry-After: ' . (int)$d['retryAfter']);
            http_response_code(429); exit('Too many requests. Please slow down.');
        }
    }

    public function statusFor(array $d): int
    {
        return $d['action'] === 'rate_limit' ? 429 : ($d['allowed'] ? 200 : 403);
    }

    /** Verify an alert webhook signature. */
    public static function verifyWebhook(string $rawBody, string $timestamp, string $signature, string $secret, int $tolerance = 300): bool
    {
        if (abs(time() - (int)$timestamp) > $tolerance) return false;
        $expected = hash_hmac('sha256', $timestamp . '.' . $rawBody, $secret);
        return hash_equals($expected, preg_replace('/^sha256=/', '', $signature));
    }
}
