<?php
require 'config.php';
require_once __DIR__ . '/includes/session_secure.php';
require 'auth_setup.php';

$pdo = get_db();
create_security_events_table($pdo);
create_dashboard_users_table($pdo);
create_visitor_logs_table($pdo);
ensure_main_admin($pdo);

if (isset($_SESSION['user'])) {
    header('Location: dashboard.php');
    exit;
}

$auth_error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = $_POST['action'] ?? 'password_login';
    if ($action === 'google_login') {
        $id_token = trim($_POST['google_id_token'] ?? '');
        $google = verify_google_id_token($id_token, $GOOGLE_CLIENT_ID);
        if (!$google) {
            $auth_error = 'Google sign-in failed. Please try again.';
        } else {
            $stmt = $pdo->prepare("SELECT * FROM dashboard_users WHERE google_sub = ? LIMIT 1");
            $stmt->execute([$google['sub']]);
            $user = $stmt->fetch(PDO::FETCH_ASSOC);

            if (!$user) {
                $stmt = $pdo->prepare("SELECT * FROM dashboard_users WHERE email = ? LIMIT 1");
                $stmt->execute([$google['email']]);
                $user = $stmt->fetch(PDO::FETCH_ASSOC);
            }

            if (!$user) {
                $generated_badge = generate_google_badge($pdo, $google['sub']);
                $stmt = $pdo->prepare("INSERT INTO dashboard_users
                    (name, position, badge_number, email, google_sub, password_hash, auth_provider, role, status)
                    VALUES (?, ?, ?, ?, ?, ?, 'google', 'user', 'pending')");
                $stmt->execute([
                    $google['name'],
                    'Google User',
                    $generated_badge,
                    $google['email'],
                    $google['sub'],
                    password_hash(bin2hex(random_bytes(16)), PASSWORD_DEFAULT)
                ]);

                $stmt = $pdo->prepare("SELECT * FROM dashboard_users WHERE id = ? LIMIT 1");
                $stmt->execute([(int) $pdo->lastInsertId()]);
                $user = $stmt->fetch(PDO::FETCH_ASSOC);
            } else {
                $stmt = $pdo->prepare("UPDATE dashboard_users SET name=?, email=?, google_sub=?, auth_provider='google' WHERE id=?");
                $stmt->execute([$google['name'], $google['email'], $google['sub'], $user['id']]);
                $stmt = $pdo->prepare("SELECT * FROM dashboard_users WHERE id = ? LIMIT 1");
                $stmt->execute([(int) $user['id']]);
                $user = $stmt->fetch(PDO::FETCH_ASSOC);
            }

            if ($user && $user['status'] !== 'rejected') {
                $_SESSION['user'] = [
                    'id' => (int) $user['id'],
                    'name' => $user['name'],
                    'position' => $user['position'],
                    'badge_number' => $user['badge_number'],
                    'role' => $user['role']
                ];
                header('Location: dashboard.php');
                exit;
            }

            $auth_error = 'Your account request was rejected. Please contact admin.';
        }
    } else {
        $badge_number = trim($_POST['badge_number'] ?? '');
        $password = $_POST['password'] ?? '';

        if ($badge_number === '' || $password === '') {
            $auth_error = 'Please enter badge number and password.';
        } else {
            $stmt = $pdo->prepare("SELECT * FROM dashboard_users WHERE badge_number = ? LIMIT 1");
            $stmt->execute([$badge_number]);
            $user = $stmt->fetch(PDO::FETCH_ASSOC);

            if (!$user || !password_verify($password, $user['password_hash'])) {
                $auth_error = 'Invalid credentials.';
            } elseif ($user['status'] === 'pending') {
                $auth_error = 'Your account is pending approval by main admin.';
            } elseif ($user['status'] === 'rejected') {
                $auth_error = 'Your account request was rejected. Please contact admin.';
            } else {
                $_SESSION['user'] = [
                    'id' => (int) $user['id'],
                    'name' => $user['name'],
                    'position' => $user['position'],
                    'badge_number' => $user['badge_number'],
                    'role' => $user['role']
                ];
                header('Location: dashboard.php');
                exit;
            }
        }
    }
}
?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Login - SentriCell</title>
<link rel="icon" href="logos/4.png" type="image/png">
<link rel="stylesheet" href="css/style.css">
</head>
<body class="auth-page">
<div class="auth-card">
    <div class="auth-brand"><img src="logos/logo.png" alt="SentriCell"></div>
    <h1>Login</h1>
    <p>Access your SentriCell dashboard.</p>

    <?php if (isset($_GET['registered'])): ?>
        <div class="notice success">
            Registration submitted. Wait for main admin approval.
        </div>
    <?php endif; ?>
    <?php if (isset($_GET['logged_out'])): ?>
        <div class="notice">
            You have been logged out.
        </div>
    <?php endif; ?>
    <?php if (isset($_GET['rejected'])): ?>
        <div class="alert">Your account request was rejected. Please contact admin.</div>
    <?php endif; ?>
    <?php if ($auth_error !== ''): ?><div class="alert"><?= htmlspecialchars($auth_error) ?></div><?php endif; ?>

    <form method="POST" action="login.php">
        <input type="hidden" name="action" value="password_login">
        <label for="badge_number">Badge Number</label>
        <input type="text" id="badge_number" name="badge_number" required>

        <label for="password">Password</label>
        <input type="password" id="password" name="password" required>

        <button class="auth-btn" type="submit">Sign In</button>
    </form>

    <?php if (!empty($GOOGLE_CLIENT_ID)): ?>
    <div class="divider">OR</div>
    <form id="googleLoginForm" method="POST" action="login.php">
        <input type="hidden" name="action" value="google_login">
        <input type="hidden" name="google_id_token" id="google_id_token">
    </form>
    <div id="g_id_onload"
         data-client_id="<?= htmlspecialchars($GOOGLE_CLIENT_ID) ?>"
         data-context="signin"
         data-ux_mode="popup"
         data-callback="handleGoogleCredential"
         data-auto_prompt="false"></div>
    <div class="g_id_signin"
         data-type="standard"
         data-shape="pill"
         data-theme="outline"
         data-text="signin_with"
         data-size="large"
         data-logo_alignment="left"></div>
    <script src="https://accounts.google.com/gsi/client" async defer></script>
    <script>
    function handleGoogleCredential(response) {
        if (!response || !response.credential) return;
        document.getElementById('google_id_token').value = response.credential;
        document.getElementById('googleLoginForm').submit();
    }
    </script>
    <?php endif; ?>

    <div class="meta">Create account? <a href="register.php">Register</a></div>
    <div class="hint">Default admin: ADMIN001 / admin123</div>
    <?php if (empty($GOOGLE_CLIENT_ID)): ?>
    <div class="hint">Set `GOOGLE_CLIENT_ID` in `config.php` to enable Google sign-in.</div>
    <?php endif; ?>
</div>
</body>
</html>
