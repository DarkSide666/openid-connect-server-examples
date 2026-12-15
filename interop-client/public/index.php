<?php

declare(strict_types=1);

use DarkSide\OidcInteropClient\Config;
use DarkSide\OidcInteropClient\DiagnosticOpenIDConnectClient;
use DarkSide\OidcInteropClient\LogoutTokenStore;
use DarkSide\OidcInteropClient\LogoutTokenValidator;
use DarkSide\OidcInteropClient\RsaJwkConverter;

require dirname(__DIR__) . '/bootstrap.php';
require dirname(__DIR__) . '/vendor/autoload.php';

ini_set('session.use_strict_mode', '1');
ini_set('session.use_only_cookies', '1');
session_name('DARKSIDE_OIDC_INTEROP_RP');
session_set_cookie_params([
    'httponly' => true,
    'secure' => true,
    'samesite' => 'Lax',
    'path' => '/',
]);
session_start();

header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('X-Frame-Options: DENY');

$codeChallengeMethod = 'S256';
$scopes = ['profile', 'email'];

$allowOfflineAccess = true;
if ($allowOfflineAccess) {
    $scopes[] = 'offline_access';
}

$escape = static fn (string $value): string => htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
$oidc = null;
$respond = static function (string $title, string $content, int $status = 200) use ($escape): never {
    http_response_code($status);
    header('Content-Type: text/html; charset=utf-8');
    echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'
        . $escape($title)
        . '</title><style>body{font:16px/1.5 system-ui,sans-serif;max-width:850px;margin:3rem auto;padding:0 1rem;color:#222}code,pre{background:#f3f4f6;padding:.2rem .35rem;border-radius:4px}pre{padding:1rem;overflow:auto}a.button{display:inline-block;padding:.7rem 1rem;background:#174ea6;color:white;text-decoration:none;border-radius:5px}</style></head><body><h1>'
        . $escape($title)
        . '</h1>' . $content . '</body></html>';
    exit;
};

try {
    $config = Config::fromEnvironment();
    $path = parse_url((string) ($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH);

    if ($path === '/health') {
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode(['status' => 'ok', 'client' => 'jumbojett/openid-connect-php'], JSON_THROW_ON_ERROR);
        exit;
    }

    if ($path === '/backchannel-logout') {
        $body = file_get_contents('php://input');
        parse_str(is_string($body) ? $body : '', $form);
        $logoutToken = $form['logout_token'] ?? null;
        if (!is_string($logoutToken) || $logoutToken === '') {
            $respond('Invalid logout request', '<p>logout_token is required.</p>', 400);
        }
        $fetchJson = static function (string $url) use ($config): array {
            $handle = curl_init($url);
            if ($handle === false) {
                throw new RuntimeException('Unable to initialize JWKS request.');
            }
            $curlOptions = [
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_CONNECTTIMEOUT => 5,
                CURLOPT_TIMEOUT => 10,
                CURLOPT_FOLLOWLOCATION => false,
                CURLOPT_HTTPHEADER => ['Accept: application/json'],
            ];
            if ($config->caBundle !== null) {
                $curlOptions[CURLOPT_CAINFO] = $config->caBundle;
            }
            curl_setopt_array($handle, $curlOptions);
            $body = curl_exec($handle);
            $status = (int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
            curl_close($handle);
            $decoded = is_string($body) ? json_decode($body, true) : null;
            if ($status !== 200 || !is_array($decoded)) {
                throw new RuntimeException('Unable to retrieve provider signing keys.');
            }
            return $decoded;
        };
        try {
            $metadata = $fetchJson($config->providerIssuer . '/.well-known/openid-configuration');
            $issuerParts = parse_url($config->providerIssuer);
            $jwksUri = $metadata['jwks_uri'] ?? null;
            $jwksParts = is_string($jwksUri) ? parse_url($jwksUri) : false;
            if (($metadata['issuer'] ?? null) !== $config->providerIssuer
                || !is_array($issuerParts) || !is_array($jwksParts)
                || strtolower((string) ($jwksParts['scheme'] ?? '')) !== strtolower((string) ($issuerParts['scheme'] ?? ''))
                || strtolower((string) ($jwksParts['host'] ?? '')) !== strtolower((string) ($issuerParts['host'] ?? ''))
                || ($jwksParts['port'] ?? null) !== ($issuerParts['port'] ?? null)
                || isset($jwksParts['user']) || isset($jwksParts['pass'])
                || isset($jwksParts['query']) || isset($jwksParts['fragment'])) {
                throw new RuntimeException('Provider discovery does not match the configured issuer.');
            }
            $jwks = $fetchJson($jwksUri);
            $keys = [];
            foreach ($jwks['keys'] ?? [] as $jwk) {
                if (is_array($jwk) && ($jwk['alg'] ?? null) === 'RS256' && is_string($jwk['kid'] ?? null)) {
                    $keys[$jwk['kid']] = RsaJwkConverter::toPem($jwk);
                }
            }
            $store = new LogoutTokenStore(dirname(__DIR__) . '/var/logout-state.json');
            $claims = (new LogoutTokenValidator($config->providerIssuer, $config->clientId, $keys, $store))->validate($logoutToken);
            $store->revokeSession($claims['sub'] ?? null, $claims['sid'] ?? null);
            header('Content-Type: application/json; charset=utf-8');
            echo json_encode(['status' => 'accepted'], JSON_THROW_ON_ERROR);
            exit;
        } catch (Throwable) {
            $respond('Invalid logout token', '<p>The Back-Channel Logout Token failed validation.</p>', 400);
        }
    }

    if ($path === '/logout') {
        unset($_SESSION['oidc_refresh_token'], $_SESSION['oidc_previous_refresh_token'], $_SESSION['refresh_csrf_token']);
        $idToken = $_SESSION['oidc_id_token'] ?? null;
        if (!is_string($idToken) || $idToken === '') {
            $respond('Already signed out', '<p>No OpenID Provider session is stored in this RP session.</p><p><a href="/">Return to the test client</a></p>');
        }
        $logoutClient = new DiagnosticOpenIDConnectClient($config->providerIssuer, $config->clientId, $config->clientSecret);
        if ($config->caBundle !== null) {
            $logoutClient->setCertPath($config->caBundle);
        }
        $endpoint = $logoutClient->endSessionEndpoint();
        if ($endpoint === null) {
            throw new RuntimeException('Provider discovery does not advertise end_session_endpoint.');
        }
        $state = bin2hex(random_bytes(32));
        $_SESSION['oidc_logout_state'] = $state;
        $query = http_build_query([
            'id_token_hint' => $idToken,
            'client_id' => $config->clientId,
            'post_logout_redirect_uri' => $config->postLogoutRedirectUri,
            'state' => $state,
        ], '', '&', PHP_QUERY_RFC3986);
        header('Location: ' . $endpoint . (str_contains($endpoint, '?') ? '&' : '?') . $query, true, 302);
        exit;
    }

    if ($path === '/signed-out') {
        $expectedState = $_SESSION['oidc_logout_state'] ?? null;
        $returnedState = $_GET['state'] ?? null;
        if (!is_string($expectedState) || !is_string($returnedState) || !hash_equals($expectedState, $returnedState)) {
            $respond('Logout state error', '<p>The post-logout state is missing or invalid.</p><p><a href="/">Return</a></p>', 400);
        }
        $_SESSION = [];
        if (ini_get('session.use_cookies')) {
            $params = session_get_cookie_params();
            setcookie(session_name(), '', time() - 42000, $params['path'], $params['domain'], $params['secure'], $params['httponly']);
        }
        session_destroy();
        $respond('Signed out', '<p>The OpenID Provider and relying-party test sessions have been cleared.</p><p><a href="/">Return to the test client</a></p>');
    }

    if ($path === '/refresh') {
        if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
            $respond('Method not allowed', '<p>Refresh token redemption requires POST.</p>', 405);
        }
        $submittedCsrf = $_POST['csrf_token'] ?? null;
        $expectedCsrf = $_SESSION['refresh_csrf_token'] ?? null;
        if (!is_string($submittedCsrf) || !is_string($expectedCsrf) || !hash_equals($expectedCsrf, $submittedCsrf)) {
            $respond('Invalid request', '<p>The refresh request could not be verified.</p>', 400);
        }
        $requestedTokenKind = $_POST['token_kind'] ?? 'current';
        $tokenKind = is_string($requestedTokenKind) && in_array($requestedTokenKind, ['previous', 'confirm'], true)
            ? $requestedTokenKind
            : 'current';
        $tokenKey = $tokenKind === 'previous' ? 'oidc_previous_refresh_token' : 'oidc_refresh_token';
        $refreshToken = $_SESSION[$tokenKey] ?? null;
        if (!is_string($refreshToken) || $refreshToken === '') {
            $respond('No refresh token', '<p>Complete an OIDC login with offline_access consent first.</p><p><a href="/">Return</a></p>', 400);
        }

        $refreshClient = new DiagnosticOpenIDConnectClient($config->providerIssuer, $config->clientId, $config->clientSecret);
        if ($config->caBundle !== null) {
            $refreshClient->setCertPath($config->caBundle);
        }
        $tokenEndpoint = $refreshClient->tokenEndpoint();
        if ($tokenEndpoint === null) {
            throw new RuntimeException('Provider discovery does not advertise a token endpoint.');
        }

        $redirectLocation = null;
        $handle = curl_init($tokenEndpoint);
        if ($handle === false) {
            throw new RuntimeException('Unable to initialize the refresh request.');
        }
        $curlOptions = [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_TIMEOUT => 15,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => http_build_query([
                'grant_type' => 'refresh_token',
                'refresh_token' => $refreshToken,
            ], '', '&', PHP_QUERY_RFC3986),
            CURLOPT_HTTPHEADER => [
                'Accept: application/json',
                'Content-Type: application/x-www-form-urlencoded',
                'Authorization: Basic ' . base64_encode(urlencode($config->clientId) . ':' . urlencode($config->clientSecret)),
            ],
            CURLOPT_HEADERFUNCTION => static function ($curl, string $line) use (&$redirectLocation): int {
                if (stripos($line, 'Location:') === 0) {
                    $redirectLocation = trim(substr($line, strlen('Location:')));
                }
                return strlen($line);
            },
        ];
        if ($config->caBundle !== null) {
            $curlOptions[CURLOPT_CAINFO] = $config->caBundle;
        }
        curl_setopt_array($handle, $curlOptions);
        $responseBody = curl_exec($handle);
        $responseCode = (int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
        $responseContentType = curl_getinfo($handle, CURLINFO_CONTENT_TYPE);
        $curlErrorNumber = curl_errno($handle);
        curl_close($handle);
        if (!is_string($responseBody)) {
            throw new RuntimeException('Refresh request failed with cURL error ' . $curlErrorNumber . '.');
        }
        if ($responseCode >= 300 && $responseCode < 400) {
            unset($_SESSION['oidc_refresh_token'], $_SESSION['oidc_previous_refresh_token'], $_SESSION['refresh_csrf_token']);
            $safeLocation = 'not provided';
            if (is_string($redirectLocation)) {
                $locationParts = parse_url($redirectLocation);
                if (is_array($locationParts)) {
                    $safeLocation = (isset($locationParts['scheme'], $locationParts['host'])
                            ? $locationParts['scheme'] . '://' . $locationParts['host']
                            : '') . ($locationParts['path'] ?? '/');
                }
            }
            throw new RuntimeException('Refresh endpoint redirected the POST with HTTP ' . $responseCode
                . ' to ' . $safeLocation . '. Review provider or virtual-host routing, then sign in again.');
        }
        $tokenResponse = json_decode($responseBody);
        if (is_object($tokenResponse) && is_string($tokenResponse->error ?? null)) {
            if ($responseCode === 400 && $tokenResponse->error === 'invalid_grant' && $tokenKind === 'previous') {
                unset($_SESSION['oidc_previous_refresh_token']);
                $_SESSION['refresh_reuse_result'] = 'rejected';
                $_SESSION['refresh_csrf_token'] = bin2hex(random_bytes(32));
                header('Location: /', true, 303);
                exit;
            }
            if ($responseCode === 400 && $tokenResponse->error === 'invalid_grant' && $tokenKind === 'confirm') {
                unset($_SESSION['oidc_refresh_token'], $_SESSION['oidc_previous_refresh_token'], $_SESSION['refresh_csrf_token']);
                $_SESSION['refresh_reuse_result'] = 'family_revoked';
                header('Location: /', true, 303);
                exit;
            }
            unset($_SESSION['oidc_refresh_token'], $_SESSION['oidc_previous_refresh_token'], $_SESSION['refresh_csrf_token']);
            $errorDescription = is_string($tokenResponse->error_description ?? null)
                ? ': ' . $tokenResponse->error_description
                : '';
            throw new RuntimeException('Refresh endpoint returned HTTP ' . $responseCode
                . ' with OAuth error ' . $tokenResponse->error . $errorDescription . ' Sign in again before another attempt.');
        }

        $replacementRefreshToken = is_object($tokenResponse) ? ($tokenResponse->refresh_token ?? null) : null;
        $accessToken = is_object($tokenResponse) ? ($tokenResponse->access_token ?? null) : null;
        if (!is_string($replacementRefreshToken) || $replacementRefreshToken === '' || !is_string($accessToken) || $accessToken === '') {
            unset($_SESSION['oidc_refresh_token'], $_SESSION['oidc_previous_refresh_token'], $_SESSION['refresh_csrf_token']);
            $missingFields = [];
            if (!is_string($accessToken) || $accessToken === '') {
                $missingFields[] = 'access_token';
            }
            if (!is_string($replacementRefreshToken) || $replacementRefreshToken === '') {
                $missingFields[] = 'rotated refresh_token';
            }
            $responseShape = is_object($tokenResponse)
                ? 'JSON fields: ' . implode(', ', array_keys(get_object_vars($tokenResponse)))
                : 'response was not a JSON object; content type: ' . ($responseContentType ?? 'unknown');
            if (!is_object($tokenResponse) && is_string($responseBody) && str_contains((string) $responseContentType, 'text/html')) {
                $htmlDetails = [];
                foreach (['title', 'h1', 'p'] as $tag) {
                    if (preg_match('/<' . $tag . '\\b[^>]*>(.*?)<\\/' . $tag . '>/is', $responseBody, $match) === 1) {
                        $detail = trim(html_entity_decode(strip_tags($match[1]), ENT_QUOTES | ENT_HTML5, 'UTF-8'));
                        $detail = str_replace([$refreshToken, $config->clientSecret], '[redacted]', $detail);
                        if ($detail !== '') {
                            $htmlDetails[] = substr($detail, 0, 240);
                        }
                    }
                    if (count($htmlDetails) >= 2) {
                        break;
                    }
                }
                if ($htmlDetails !== []) {
                    $responseShape .= '; page says: ' . implode(' — ', $htmlDetails);
                }
            }
            throw new RuntimeException('Refresh endpoint returned HTTP ' . $responseCode
                . ' without ' . implode(' and ', $missingFields) . '. ' . $responseShape
                . '. Sign in again before another attempt.');
        }

        if ($tokenKind === 'previous' || $tokenKind === 'confirm') {
            $_SESSION['oidc_refresh_token'] = $replacementRefreshToken;
            unset($_SESSION['oidc_previous_refresh_token']);
            $_SESSION['refresh_reuse_result'] = $tokenKind === 'previous' ? 'accepted' : 'not_revoked';
        } else {
            $refreshTokenRotated = !hash_equals($refreshToken, $replacementRefreshToken);
            if ($refreshTokenRotated) {
                $_SESSION['oidc_previous_refresh_token'] = $refreshToken;
            } else {
                unset($_SESSION['oidc_previous_refresh_token']);
            }
            $_SESSION['oidc_refresh_token'] = $replacementRefreshToken;
            $_SESSION['refresh_result'] = [
                'access_token_received' => true,
                'refresh_token_rotated' => $refreshTokenRotated,
            ];
        }
        $_SESSION['refresh_csrf_token'] = bin2hex(random_bytes(32));
        header('Location: /', true, 303);
        exit;
    }

    if ($path === '/key-rotation/prepare') {
        if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
            $respond('Method not allowed', '<p>Key-rotation preparation requires POST.</p>', 405);
        }
        $submittedCsrf = $_POST['csrf_token'] ?? null;
        $expectedCsrf = $_SESSION['key_rotation_csrf_token'] ?? null;
        $idToken = $_SESSION['oidc_id_token'] ?? null;
        $keyId = $_SESSION['oidc_id_token_kid'] ?? null;
        $expiresAt = $_SESSION['oidc_id_token_exp'] ?? null;
        if (!is_string($submittedCsrf) || !is_string($expectedCsrf) || !hash_equals($expectedCsrf, $submittedCsrf)
            || !is_string($idToken) || $idToken === '' || !is_string($keyId) || !is_int($expiresAt) || $expiresAt <= time()) {
            $respond('Unable to prepare rotation test', '<p>Complete a fresh OIDC login before saving a token for the rotation check.</p>', 400);
        }

        $stateDirectory = dirname(__DIR__) . '/var';
        if (!is_dir($stateDirectory) && !mkdir($stateDirectory, 0700, true) && !is_dir($stateDirectory)) {
            throw new RuntimeException('Unable to create the local key-rotation state directory.');
        }
        $state = [
            'issuer' => $config->providerIssuer,
            'client_id' => $config->clientId,
            'old_kid' => $keyId,
            'id_token' => $idToken,
            'expires_at' => $expiresAt,
            'prepared_at' => time(),
        ];
        $statePath = $stateDirectory . '/key-rotation-state.json';
        if (file_put_contents($statePath, json_encode($state, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES), LOCK_EX) === false) {
            throw new RuntimeException('Unable to save the temporary key-rotation state.');
        }
        @chmod($statePath, 0600);
        unset($_SESSION['key_rotation_csrf_token']);
        $respond('Rotation test prepared', '<p>The verified ID Token was saved locally for the rotation check. It expires at '
            . $escape(gmdate('Y-m-d H:i:s', $expiresAt) . ' UTC') . '.</p><p><a href="/">Return to the test client</a></p>');
    }

    if ($path === '/login' || $path === '/callback') {
        $oidc = new DiagnosticOpenIDConnectClient($config->providerIssuer, $config->clientId, $config->clientSecret);
        $oidc->setRedirectURL($config->redirectUri);
        $oidc->setCodeChallengeMethod($codeChallengeMethod);
        $oidc->addScope($scopes);
        if ($allowOfflineAccess) {
            $oidc->addAuthParam(['prompt' => 'consent']);
        }
        if ($config->caBundle !== null) {
            $oidc->setCertPath($config->caBundle);
        }

        $authenticated = $oidc->authenticate();
        if (!$authenticated) {
            $respond('Redirecting', '<p>Redirecting to the OpenID Provider...</p>');
        }

        $claims = $oidc->getVerifiedClaims();
        $header = $oidc->getIdTokenHeader();
        if (!is_object($claims)
            || !isset($claims->iss, $claims->sub, $claims->aud, $claims->exp, $claims->nonce)
            || !is_string($claims->iss)
            || !hash_equals($config->providerIssuer, $claims->iss)
            || !is_string($claims->sub)
            || $claims->sub === ''
            || !is_string($claims->nonce)
            || $claims->nonce === '') {
            throw new RuntimeException('The independently validated ID Token is missing required OIDC claims, including nonce.');
        }
        if (!is_object($header) || ($header->alg ?? null) !== 'RS256' || !is_string($header->kid ?? null)) {
            throw new RuntimeException('The ID Token did not use the expected RS256 algorithm and key identifier.');
        }
        $audienceIsValid = is_string($claims->aud)
            ? hash_equals($config->clientId, $claims->aud)
            : is_array($claims->aud) && in_array($config->clientId, $claims->aud, true)
                && (count($claims->aud) === 1 || ($claims->azp ?? null) === $config->clientId);
        if (!$audienceIsValid) {
            throw new RuntimeException('The ID Token audience or authorized-party claim is invalid.');
        }

        $userInfo = $oidc->requestUserInfo();
        if (!is_object($userInfo) || !is_string($userInfo->sub ?? null) || !hash_equals($claims->sub, $userInfo->sub)) {
            throw new RuntimeException('UserInfo sub does not match the ID Token sub.');
        }
        $idToken = $oidc->getIdToken();
        if (!is_string($idToken) || $idToken === '') {
            throw new RuntimeException('The RP library did not retain the verified ID Token for logout.');
        }

        $result = [
            'result' => 'success',
            'client_library' => 'jumbojett/openid-connect-php',
            'issuer' => $claims->iss,
            'subject' => $claims->sub,
            'audience' => $claims->aud,
            'id_token_algorithm' => $header->alg,
            'key_id' => $header->kid,
            'nonce_present_and_validated_by_client_library' => true,
            'pkce_method_requested' => $codeChallengeMethod,
            'userinfo_subject_matches_id_token' => true,
            'userinfo' => get_object_vars($userInfo),
        ];
        $_SESSION['oidc_interop_success'] = true;
        $_SESSION['oidc_id_token'] = $idToken;
        $_SESSION['oidc_id_token_kid'] = $header->kid;
        $_SESSION['oidc_id_token_exp'] = $claims->exp;
        $rotationCsrfToken = bin2hex(random_bytes(32));
        $_SESSION['key_rotation_csrf_token'] = $rotationCsrfToken;
        $_SESSION['oidc_subject'] = $claims->sub;
        $_SESSION['oidc_sid'] = is_string($claims->sid ?? null) ? $claims->sid : null;
        $refreshToken = $oidc->getRefreshToken();
        $refreshForm = '';
        if (is_string($refreshToken) && $refreshToken !== '') {
            unset($_SESSION['oidc_previous_refresh_token']);
            $_SESSION['oidc_refresh_token'] = $refreshToken;
            $csrfToken = bin2hex(random_bytes(32));
            $_SESSION['refresh_csrf_token'] = $csrfToken;
            $refreshForm = '<form method="post" action="/refresh"><input type="hidden" name="csrf_token" value="'
                . $escape($csrfToken) . '"><input type="hidden" name="token_kind" value="current"><button type="submit">Redeem refresh token</button></form>';
        } else {
            unset($_SESSION['oidc_refresh_token'], $_SESSION['oidc_previous_refresh_token'], $_SESSION['refresh_csrf_token']);
        }
        $json = json_encode($result, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        $rotationForm = '<form method="post" action="/key-rotation/prepare"><input type="hidden" name="csrf_token" value="'
            . $escape($rotationCsrfToken) . '"><button type="submit">Save this ID Token for key-rotation testing</button></form>';
        $respond('OIDC interoperability successful', '<p>The independent relying-party library completed the Authorization Code flow, validated the ID Token signature and claims, and retrieved matching UserInfo.</p><pre>' . $escape($json) . '</pre>' . $refreshForm . $rotationForm . '<p><a href="/logout">Clear client session</a></p>');
    }

    if ($path !== '/') {
        $respond('Not found', '<p>Unknown route.</p>', 404);
    }

    $issuer = $escape($config->providerIssuer);
    $redirect = $escape($config->redirectUri);
    $store = new LogoutTokenStore(dirname(__DIR__) . '/var/logout-state.json');
    $subject = is_string($_SESSION['oidc_subject'] ?? null) ? $_SESSION['oidc_subject'] : null;
    $sessionId = is_string($_SESSION['oidc_sid'] ?? null) ? $_SESSION['oidc_sid'] : null;
    $remotelySignedOut = $store->isSessionRevoked($subject, $sessionId);
    if ($remotelySignedOut) {
        $_SESSION = [];
    }
    $refreshResult = $_SESSION['refresh_result'] ?? null;
    unset($_SESSION['refresh_result']);
    $refreshStatus = is_array($refreshResult)
        ? '<p>Refresh token redeemed. Access token received: <strong>yes</strong>; refresh token rotated: <strong>'
            . (!empty($refreshResult['refresh_token_rotated']) ? 'yes' : 'no') . '</strong>.</p>'
        : '';
    $reuseResult = $_SESSION['refresh_reuse_result'] ?? null;
    unset($_SESSION['refresh_reuse_result']);
    $reuseStatus = match ($reuseResult) {
        'rejected' => '<p>Spent refresh token was rejected with invalid_grant. Confirm the replacement token is also rejected to verify family revocation.</p>',
        'family_revoked' => '<p>Refresh-token reuse was rejected, and the replacement token was also rejected. Family revocation confirmed.</p>',
        'accepted' => '<p><strong>Failure:</strong> the provider accepted a spent refresh token.</p>',
        'not_revoked' => '<p><strong>Failure:</strong> the replacement token remained valid after refresh-token reuse.</p>',
        default => '',
    };
    $refreshForm = '';
    if (!$remotelySignedOut && is_string($_SESSION['oidc_refresh_token'] ?? null)) {
        $csrfToken = $_SESSION['refresh_csrf_token'] ?? null;
        if (!is_string($csrfToken) || $csrfToken === '') {
            $csrfToken = bin2hex(random_bytes(32));
            $_SESSION['refresh_csrf_token'] = $csrfToken;
        }
        $refreshForm = '<form method="post" action="/refresh"><input type="hidden" name="csrf_token" value="'
            . $escape($csrfToken) . '"><input type="hidden" name="token_kind" value="current"><button type="submit">Redeem refresh token</button></form>';
        if (is_string($_SESSION['oidc_previous_refresh_token'] ?? null)) {
            $refreshForm .= '<form method="post" action="/refresh"><input type="hidden" name="csrf_token" value="'
                . $escape($csrfToken) . '"><input type="hidden" name="token_kind" value="previous"><button type="submit">Test replay rejection (revokes token family)</button></form>';
        }
        if ($reuseResult === 'rejected' && is_string($_SESSION['oidc_refresh_token'] ?? null)) {
            $refreshForm .= '<form method="post" action="/refresh"><input type="hidden" name="csrf_token" value="'
                . $escape($csrfToken) . '"><input type="hidden" name="token_kind" value="confirm"><button type="submit">Confirm token-family revocation</button></form>';
        }
    }
    $status = $remotelySignedOut
        ? '<p>The provider ended this RP session through Back-Channel Logout.</p>'
        : (isset($_SESSION['oidc_interop_success']) ? '<p>Previous login completed successfully in this browser session.</p>' : '');
    $respond('Independent OIDC relying-party test client', $status
        . $refreshStatus
        . $reuseStatus
        . $refreshForm
        . '<p>This application uses <code>jumbojett/openid-connect-php</code>, independently of the DarkSide OIDC Provider library.</p>'
        . '<ul>'
        . '<li>Provider issuer: <code>' . $issuer . '</code></li>'
        . '<li>Registered redirect URI: <code>' . $redirect . '</code></li>'
        . '<li>Flow: Authorization Code</li>'
        . '<li>PKCE: ' . $codeChallengeMethod . '</li>'
        . '<li>Scopes: openid ' . implode(' ', $scopes) . '</li>'
        . '<li>Client authentication: client_secret_basic</li>'
        . '</ul>'
        . '<p><a class="button" href="/login">Start OIDC login</a></p><p><a href="/health">Client health check</a></p>');
} catch (Throwable $exception) {
    $details = '';
    if ($oidc instanceof DiagnosticOpenIDConnectClient) {
        $diagnostics = $oidc->claimValidationDiagnostics();
        if ($diagnostics !== []) {
            $diagnosticJson = json_encode($diagnostics, JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR);
            $details = '<p>Non-sensitive ID Token claim checks:</p><pre>' . $escape($diagnosticJson) . '</pre>';
        }
    }

    $respond('OIDC interoperability failed', '<p>The relying-party test did not complete.</p><pre>' . $escape($exception->getMessage()) . '</pre>' . $details . '<p>These diagnostics show which standard claim check failed; they do not display the ID Token, nonce, client secret or other credentials.</p><p><a href="/">Return</a></p>', 500);
}
