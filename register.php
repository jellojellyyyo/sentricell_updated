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

$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $name = trim($_POST['name'] ?? '');
    $position = trim($_POST['position'] ?? '');
    $badge_number = trim($_POST['badge_number'] ?? '');
    $password = $_POST['password'] ?? '';

    if ($name === '' || $position === '' || $badge_number === '' || $password === '') {
        $error = 'All fields are required.';
    } elseif (!isset($_POST['privacy_consent']) || $_POST['privacy_consent'] !== '1') {
        $error = 'You must agree to the Privacy Notice (RA 10173) before registering.';
    } elseif (strlen($password) < 6) {
        $error = 'Password must be at least 6 characters.';
    } else {
        $stmt = $pdo->prepare("SELECT id FROM dashboard_users WHERE badge_number = ? LIMIT 1");
        $stmt->execute([$badge_number]);
        if ($stmt->fetch(PDO::FETCH_ASSOC)) {
            $error = 'Badge number already exists.';
        } else {
            $stmt = $pdo->prepare("INSERT INTO dashboard_users (name, position, badge_number, password_hash, role, status, privacy_accepted_at)
                VALUES (?, ?, ?, ?, 'user', 'pending', NOW())");
            $stmt->execute([$name, $position, $badge_number, password_hash($password, PASSWORD_DEFAULT)]);
            header('Location: login.php?registered=1');
            exit;
        }
    }
}
?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Register - SentriCell</title>
<link rel="icon" href="logos/4.png" type="image/png">
<link rel="stylesheet" href="css/style.css">
</head>
<body class="auth-page">
<div class="auth-card" style="max-width: 500px;">
    <div class="auth-brand"><img src="logos/logo.png" alt="SentriCell"></div>
    <h1>Register Account</h1>
    <p>Submit your account request for admin approval.</p>
    <?php if ($error !== ''): ?><div class="alert"><?= htmlspecialchars($error) ?></div><?php endif; ?>

    <form method="POST" action="register.php">
        <label for="name">Name</label>
        <input type="text" id="name" name="name" required>

        <label for="position">Position</label>
        <input type="text" id="position" name="position" required>

        <label for="badge_number">Badge Number</label>
        <input type="text" id="badge_number" name="badge_number" required>

        <label for="password">Password</label>
        <input type="password" id="password" name="password" minlength="6" required>

        <div class="auth-privacy-consent" role="group" aria-labelledby="register_privacy_label">
            <input type="checkbox" name="privacy_consent" value="1" required class="auth-privacy-consent__input" id="register_privacy_consent">
            <label for="register_privacy_consent" class="auth-privacy-consent__label" id="register_privacy_label">I have read the <strong>Privacy Notice</strong> (RA 10173 — Data Privacy Act). I understand that my name, badge number, and account data will be processed for access and security purposes. <em>Template — replace with your organization’s full notice.</em></label>
        </div>

        <button class="auth-btn" type="submit">Submit Request</button>
    </form>

    <div class="meta">Already have an account? <a href="login.php">Login</a></div>
</div>
</body>
</html>
