<?php
/**
 * Legacy endpoint: single-step EULA accept. New flow uses consent_accept.php with kind=privacy|terms|eula.
 */
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && !isset($_POST['kind'])) {
    $_POST['kind'] = 'eula';
}
require __DIR__ . '/consent_accept.php';
