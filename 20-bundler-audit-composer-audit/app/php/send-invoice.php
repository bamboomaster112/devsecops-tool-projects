<?php
// Renders an invoice with Twig, fetches the customer's address over HTTP with Guzzle,
// and sends it with SwiftMailer. Run: php send-invoice.php <invoice-id>
require __DIR__ . '/vendor/autoload.php';

$http = new GuzzleHttp\Client(['base_uri' => 'https://crm.internal.example/', 'timeout' => 5]);
$customer = json_decode((string) $http->get('customers/' . urlencode($argv[1] ?? '1'))->getBody(), true);

$twig = new Twig\Environment(new Twig\Loader\FilesystemLoader(__DIR__ . '/templates'), ['autoescape' => 'html']);
$body = $twig->render('invoice.html.twig', ['customer' => $customer]);

$mailer = new Swift_Mailer(new Swift_SmtpTransport('smtp.internal.example', 587, 'tls'));
$mailer->send((new Swift_Message('Your invoice'))->setTo($customer['email'])->setBody($body, 'text/html'));
