<?php
header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');

require_once 'PhishingDetector.php';

$response = ['success' => false, 'error' => 'Invalid request.'];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $input = json_decode(file_get_contents('php://input'), true);
    $url   = trim($input['url'] ?? $_POST['url'] ?? '');

    if (empty($url)) {
        $response = ['success' => false, 'error' => 'Please provide a URL to analyze.'];
    } else {
        $detector = new PhishingDetector();
        $result   = $detector->analyzeUrl($url);
        $response = ['success' => true, 'url' => htmlspecialchars($url), 'result' => $result];
    }
}

echo json_encode($response);
