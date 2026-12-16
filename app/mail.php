<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/vendor/autoload.php';

use PHPMailer\PHPMailer\Exception as PHPMailerException;
use PHPMailer\PHPMailer\PHPMailer;

function sendPasswordResetEmail(string $recipient, string $name, string $resetUrl): void
{
    if (
        SMTP_HOST === ''
        || filter_var(SMTP_USERNAME, FILTER_VALIDATE_EMAIL) === false
        || SMTP_PASSWORD === ''
        || filter_var(MAIL_FROM, FILTER_VALIDATE_EMAIL) === false
        || preg_match('/[\r\n]/', SMTP_HOST)
        || preg_match('/[\r\n]/', MAIL_FROM)
        || filter_var(SMTP_PORT, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 65535]]) === false
        || !in_array(SMTP_SECURE, ['ssl', 'tls'], true)
        || filter_var($recipient, FILTER_VALIDATE_EMAIL) === false
        || filter_var($resetUrl, FILTER_VALIDATE_URL) === false
        || strtolower((string) parse_url($resetUrl, PHP_URL_SCHEME)) !== 'https'
    ) {
        throw new RuntimeException('La configuración SMTP no está completa o no es válida.');
    }

    $mailer = new PHPMailer(true);
    try {
        $mailer->isSMTP();
        $mailer->Host = SMTP_HOST;
        $mailer->SMTPAuth = true;
        $mailer->Username = SMTP_USERNAME;
        $mailer->Password = SMTP_PASSWORD;
        $mailer->Port = (int) SMTP_PORT;
        $mailer->SMTPSecure = SMTP_SECURE === 'ssl'
            ? PHPMailer::ENCRYPTION_SMTPS
            : PHPMailer::ENCRYPTION_STARTTLS;
        $mailer->Timeout = 20;
        $mailer->CharSet = PHPMailer::CHARSET_UTF8;
        $mailer->Encoding = PHPMailer::ENCODING_QUOTED_PRINTABLE;
        $mailer->setFrom(MAIL_FROM, 'Shalom Biladi Auth');
        $mailer->addAddress($recipient, $name);
        $mailer->isHTML(false);
        $mailer->Subject = 'Configura tu contraseña - Shalom Biladi';
        $mailer->Body = "Hola {$name},\n\n"
            . "Se creó tu cuenta de Shalom Biladi Auth. Define tu contraseña desde este enlace:\n"
            . "{$resetUrl}\n\n"
            . "El enlace es de un solo uso y vence en 72 horas. Si no esperabas este mensaje, "
            . "ignóralo y contacta al administrador.\n";
        $mailer->send();
    } catch (PHPMailerException $exception) {
        throw new RuntimeException(
            'No se pudo enviar el correo mediante SMTP: ' . $mailer->ErrorInfo,
            0,
            $exception
        );
    }
}
