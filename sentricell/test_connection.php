<?php
// Simple test endpoint to verify server is accessible
header('Content-Type: application/json');
echo json_encode([
    'status' => 'ok',
    'message' => 'Server is reachable!',
    'timestamp' => date('Y-m-d H:i:s'),
    'server_ip' => $_SERVER['SERVER_ADDR'] ?? 'unknown',
    'client_ip' => $_SERVER['REMOTE_ADDR'] ?? 'unknown'
]);

