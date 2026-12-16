<?php
declare(strict_types=1);

putenv('SMTP_HOST=smtp.hostinger.com');
putenv('SMTP_PORT=465');
putenv('SMTP_SECURE=ssl');
putenv('SMTP_USERNAME=test@example.com');
putenv('SMTP_PASSWORD=');
putenv('MAIL_FROM=test@example.com');

require_once __DIR__ . '/../app/config.php';
require_once __DIR__ . '/../app/mail.php';

try {
    sendPasswordResetEmail('recipient@example.com', 'Test', 'https://auth.example/reset');
} catch (RuntimeException $exception) {
    if ($exception->getMessage() === 'La configuración SMTP no está completa o no es válida.') {
        echo 'PASS: missing SMTP password is rejected before connecting' . PHP_EOL;
        exit(0);
    }

    throw $exception;
}

throw new RuntimeException('Expected an incomplete SMTP configuration to be rejected.');
