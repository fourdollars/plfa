<?php
// PHP Log File Analyzer
//
// This file is part of the PHP Log File Analyzer.
//
// Copyright (c) 2025 Gemini
//
// This software is licensed under the MIT License.
// For the full license text, see the LICENSE file.
//
// Author: Gemini
// Version: 6.7

// --- ERROR REPORTING & RESOURCES ---
ini_set('display_errors', 1);
error_reporting(E_ALL);
set_time_limit(0);
ini_set('memory_limit', '-1');

// --- CONFIGURATION ---
define('USERNAME', 'admin');
define('PASSWORD', 'password123'); // For dashboard access
define('LOG_DIRECTORY_PATH', __DIR__ . '/');
define('CACHE_DIRECTORY_PATH', __DIR__ . '/cache');

// --- INITIALIZATION ---
session_start();

// --- MANIFEST SERVING ENDPOINT ---
// This block serves a list of available cache files and their modification times.
if (isset($_GET['data']) && $_GET['data'] === 'manifest') {
    if (!isset($_SESSION['loggedin']) || $_SESSION['loggedin'] !== true) {
        http_response_code(403);
        echo json_encode(['error' => 'Forbidden']);
        exit;
    }

    try {
        $manifest = [];
        if (is_dir(CACHE_DIRECTORY_PATH)) {
            $cache_files = new RegexIterator(new DirectoryIterator(CACHE_DIRECTORY_PATH), '/\.jsonl$/i');
            foreach ($cache_files as $file_info) {
                if ($file_info->isFile() && $file_info->isReadable()) {
                    $manifest[] = [
                        'file' => $file_info->getFilename(),
                        'mtime' => $file_info->getMTime()
                    ];
                }
            }
        }
        header('Content-Type: application/json');
        header('Cache-Control: no-cache, must-revalidate'); // Ensure manifest is not cached
        echo json_encode($manifest);
    } catch (Throwable $e) {
        http_response_code(500);
        echo json_encode(['error' => 'Failed to generate manifest: ' . $e->getMessage()]);
    }
    exit;
}

// --- LOGOUT LOGIC ---
if (isset($_GET['logout'])) {
    session_destroy();
    header('Location: ' . basename(__FILE__));
    exit;
}

// --- LOGIN LOGIC ---
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (isset($_POST['username']) && isset($_POST['password'])) {
        if ($_POST['username'] === USERNAME && $_POST['password'] === PASSWORD) {
            $_SESSION['loggedin'] = true;
            header('Location: ' . basename(__FILE__));
            exit;
        } else {
            $login_error = 'Invalid username or password.';
        }
    }
}

// --- HELPER FUNCTIONS ---
function parseUserAgent(string $userAgent): array {
    $browser = 'Unknown'; $os = 'Unknown';
    $browsers = ['Firefox'=>'Firefox','MSIE'=>'Internet Explorer','Trident'=>'Internet Explorer','Edge'=>'Microsoft Edge','Chrome'=>'Google Chrome','Safari'=>'Apple Safari','Opera'=>'Opera','Netscape'=>'Netscape'];
    foreach ($browsers as $key => $value) { if (stripos($userAgent, $key) !== false) { $browser = $value; if ($browser === 'Google Chrome') break; } }
    if ($browser === 'Apple Safari' && stripos($userAgent, 'Chrome') !== false) { $browser = 'Google Chrome'; }
    $oses = ['Windows NT 10.0'=>'Windows 10/11','Windows NT 6.3'=>'Windows 8.1','Windows NT 6.2'=>'Windows 8','Windows NT 6.1'=>'Windows 7','Windows NT 6.0'=>'Windows Vista','Windows NT 5.1'=>'Windows XP','Windows'=>'Windows','Linux'=>'Linux','Ubuntu'=>'Ubuntu','Macintosh'=>'macOS','Android'=>'Android','iPhone'=>'iOS','iPad'=>'iOS'];
    foreach ($oses as $key => $value) { if (stripos($userAgent, $key) !== false) { $os = $value; break; } }
    return ['browser' => $browser, 'os' => $os];
}
function isKnownBot(string $userAgent): bool {
    // Rule 1: If the User-Agent does not start "Mozilla/5.0 (", it's a bot.
    if (!preg_match('/^Mozilla\/5\.0 \(/i', $userAgent)) {
        return true;
    }

    // Rule 2: Identify Chrome version < 137 as a bot.
    if (strpos($userAgent, 'Chrome/') !== false) {
        $chromeVersion = null;

        // Extract Chrome version (e.g., 138.0.0.0)
        if (preg_match('/Chrome\/([\d\.]+)/i', $userAgent, $ff_matches)) {
            $chromeVersion = $ff_matches[1];
        } else {
            return true;
        }

        // Chrome major version must be >= 136
        if (version_compare($chromeVersion, '136', '<')) {
            return true;
        }
    }
    
    // Rule 3: Advanced Gecko/Firefox validation
    if (strpos($userAgent, 'Firefox') !== false || strpos($userAgent, 'firefox') !== false || strpos($userAgent, 'Gecko/') !== false || strpos($userAgent, 'gecko/') !== false) {
        $firefoxVersion = null;
        $rvVersion = null;
        $geckoVersion = null;

        // Extract Firefox version (e.g., 141.0)
        if (preg_match('/Firefox\/([\d\.]+)/i', $userAgent, $ff_matches)) {
            $firefoxVersion = $ff_matches[1];
        } else {
            return true; // Contains "Firefox" but not "Firefox/", so it's a bot.
        }

        // Firefox major version must be >= 136
        if (version_compare($firefoxVersion, '136', '<')) {
            return true;
        }

        // Extract rv: version from the parenthesis part (e.g., 141.0)
        if (preg_match('/rv:([\d\.]+)/i', $userAgent, $rv_matches)) {
            $rvVersion = $rv_matches[1];
        }

        // Extract Gecko version
        if (preg_match('/Gecko\/([\d\.]+)/i', $userAgent, $gecko_matches)) {
            $geckoVersion = $gecko_matches[1];
        }

        // All three versions must exist and match, or Gecko must be the static 20100101 version.
        $versionsMatch = ($firefoxVersion === $rvVersion);
        $isValidGecko = ($geckoVersion === '20100101' || $firefoxVersion === $geckoVersion);

        if (!($versionsMatch && $isValidGecko)) {
            return true;
        }
    }   
    
    // Rule 4: Advanced CriOS validation
    if (strpos($userAgent, 'CriOS/') !== false) {
        $criosVersion = null;
        $appleWebKitVersion = null;
        $safariVersion = null;

        if (preg_match('/CriOS\/(\d+)\./i', $userAgent, $matches)) {
            $criosVersion = (int)$matches[1];
        } else {
            return true;
        }

        if (preg_match('/AppleWebKit\/([\d\.]+)/i', $userAgent, $matches)) {
            $appleWebKitVersion = $matches[1];
        } else {
            return true;
        }

        if (preg_match('/Safari\/([\d\.]+)/i', $userAgent, $matches)) {
            $safariVersion = $matches[1];
        } else {
            return true;
        }

        if (version_compare($safariVersion, '537.36', '<')) {
            return true;
        }

        if (version_compare($safariVersion, $appleWebKitVersion, '>')) {
            return true;
        }

        // CriOS major version must be >= 136
        if ($criosVersion < 136) {
            return true;
        }    
    }
    
    // Rule 5: Check for matching and valid AppleWebKit and Safari versions (for non-CriOS)
    if (strpos($userAgent, 'AppleWebKit/') !== false && strpos($userAgent, 'CriOS/') === false) {
        $appleWebKitVersion = null;
        $safariVersion = null;

        if (preg_match('/AppleWebKit\/([\d\.]+)/i', $userAgent, $matches)) {
            $appleWebKitVersion = $matches[1];
        }

        if (preg_match('/Safari\/([\d\.]+)/i', $userAgent, $matches)) {
            $safariVersion = $matches[1];
        }

        // If AppleWebKit is present but Safari is not, or if versions don't match,
        // or if the version is less than 537.36, it's a bot.
        if ($appleWebKitVersion === null || $safariVersion === null || $appleWebKitVersion !== $safariVersion || version_compare($safariVersion, '537.36', '<')) {
            return true;
        }
    }
    
    // Rule 6: Check for common bot keywords.
    $bots = ['bot','crawler','spider','slurp','bingpreview','googlebot','yahoo','duckduckgo','yandex','baidu','ahrefsbot','semrushbot','http','.NET CLR','Windows NT 5','Windows NT 6','Windows NT 7','Windows NT 9','Trident'];
    foreach ($bots as $bot) { if (stripos($userAgent, $bot) !== false) return true; }
    
    return false;
}
function renderCard(string $title, $value, string $icon): void { echo <<<HTML
<div class="bg-white rounded-lg shadow-md p-6 flex items-center">{$icon}<div class="ml-4"><p class="text-gray-500 text-sm font-medium">{$title}</p><p class="text-2xl font-bold text-gray-800">{$value}</p></div></div>
HTML; }
function renderTable(string $title, array $data, array $headers, ?string $filter_type = null): void {
    $key_cell_class = ($filter_type === 'user-agent') ? 'whitespace-normal break-all' : 'whitespace-nowrap break-all';
    echo '<div class="bg-white rounded-lg shadow-md p-6"><h3 class="text-xl font-semibold text-gray-700 mb-4">'.$title.'</h3><div class="overflow-x-auto"><table class="min-w-full divide-y divide-gray-200"><thead class="bg-gray-50"><tr>';
    foreach ($headers as $header) { echo "<th class=\"px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider\">{$header}</th>"; }
    echo '</tr></thead><tbody class="bg-white divide-y divide-gray-200">';
    $rank = 1;
    if (empty($data)) { echo '<tr><td colspan="'.count($headers).'" class="px-6 py-4 text-center text-gray-500">No data available.</td></tr>'; } 
    else { foreach ($data as $key => $value) {
        $clickable_class = $filter_type ? 'cursor-pointer hover:bg-blue-50' : '';
        echo "<tr class='{$clickable_class}' data-filter-type=\"".htmlspecialchars($filter_type ?? '')."\" data-filter-value=\"".htmlspecialchars($key)."\"><td class=\"px-6 py-4 whitespace-nowrap text-sm text-gray-500\">{$rank}</td><td class=\"px-6 py-4 text-sm text-blue-600 font-medium {$key_cell_class}\">".htmlspecialchars($key)."</td><td class=\"px-6 py-4 whitespace-nowrap text-sm text-gray-500\">{$value}</td></tr>";
        $rank++;
    }}
    echo '</tbody></table></div></div>';
}

// --- MAIN APPLICATION LOGIC (if logged in) ---
if (isset($_SESSION['loggedin']) && $_SESSION['loggedin'] === true) {
    $stats = [
        'total_requests' => 0, 'known_bot_requests' => 0, 'ips' => [], 'ip_groups' => [], 'pages' => [],
        'browsers' => [], 'os' => [], 'known_bots' => [], 'filtered_ips' => [], 'bot_ips' => [],
        'user_agents' => [], 'user_agents_structured' => [],
        'processed_files' => [], 'error' => null,
    ];

    try {
        if (!is_dir(LOG_DIRECTORY_PATH)) throw new Exception('Log directory not found.');
        if (!is_dir(CACHE_DIRECTORY_PATH)) {
            if (!mkdir(CACHE_DIRECTORY_PATH, 0755, true)) throw new Exception('Failed to create cache directory.');
        }
        
        $log_files = new RegexIterator(new DirectoryIterator(LOG_DIRECTORY_PATH), '/^access\.log(|\.\d{4}-\d{2}-\d{2}(\.gz)?)$/i');
        $pattern = '/^(\S+) \S+ \S+ \[(.*?)\].*?"(?:GET|POST|HEAD) (.*?) HTTP.*?" (\d{3}) (\S+) ".*?" "(.*?)"$/';

        foreach ($log_files as $file_info) {
            if ($file_info->isFile() && $file_info->isReadable()) {
                $file_path = $file_info->getPathname();
                $base_filename = preg_replace('/\.gz$/i', '', $file_info->getFilename());
                $cache_path = CACHE_DIRECTORY_PATH . '/' . $base_filename . '.jsonl';
                $stats['processed_files'][] = $file_info->getFilename();

                if (!file_exists($cache_path) || $file_info->getMTime() > filemtime($cache_path)) {
                    $cache_handle = fopen($cache_path, 'w');
                    $log_handle = str_ends_with(strtolower($file_path), '.gz') ? gzopen($file_path, 'r') : fopen($file_path, 'r');
                    if ($log_handle && $cache_handle) {
                        while (($line = fgets($log_handle)) !== false) {
                            if (preg_match($pattern, trim($line), $matches)) {
                                $datetime_obj = DateTime::createFromFormat('d/M/Y:H:i:s O', $matches[2]);
                                if ($datetime_obj) {
                                    $datetime_obj->setTimezone(new DateTimeZone('UTC'));
                                    $utc_iso_time = $datetime_obj->format(DateTime::ATOM); // ISO-8601 format
                                } else {
                                    $utc_iso_time = 'Invalid Date';
                                }
                                $log_entry = ['ip' => $matches[1],'datetime' => $utc_iso_time,'request' => $matches[3],'status' => $matches[4],'size' => $matches[5] === '-' ? 0 : (int)$matches[5],'userAgent' => $matches[6]];
                                fwrite($cache_handle, json_encode($log_entry) . PHP_EOL);
                            }
                        }
                        fclose($log_handle);
                        fclose($cache_handle);
                    }
                }
            }
        }
        
        // --- Aggregate stats from ALL cache files every time for robustness ---
        $cache_files_agg = new RegexIterator(new DirectoryIterator(CACHE_DIRECTORY_PATH), '/\.jsonl$/i');
        
        foreach ($cache_files_agg as $file_info) {
            if ($file_info->isFile() && $file_info->isReadable()) {
                $agg_handle = fopen($file_info->getPathname(), 'r');
                if ($agg_handle) {
                    while (($line = fgets($agg_handle)) !== false) {
                        if (trim($line) === '') continue;
                        $log_entry = json_decode($line, true);
                        if (!$log_entry) continue;
                        
                        $stats['total_requests']++;
                        $ip = $log_entry['ip']; $userAgent = $log_entry['userAgent'];
                        $stats['ips'][$ip] = ($stats['ips'][$ip] ?? 0) + 1;
                        $stats['user_agents'][$userAgent] = ($stats['user_agents'][$userAgent] ?? 0) + 1;
                        $ip_parts = explode('.', $ip); if (count($ip_parts) === 4) { $ip_group = $ip_parts[0].'.'.$ip_parts[1].'.X.X'; $stats['ip_groups'][$ip_group] = ($stats['ip_groups'][$ip_group] ?? 0) + 1; }
                        $page_clean = preg_replace(['/&sid=[a-f0-9]{32}/', '/\?sid=[a-f0-9]{32}$/'], '', $log_entry['request']); $stats['pages'][$page_clean] = ($stats['pages'][$page_clean] ?? 0) + 1;
                        if (isKnownBot($userAgent)) { 
                            $stats['known_bot_requests']++; 
                            $stats['known_bots'][$userAgent] = ($stats['known_bots'][$userAgent] ?? 0) + 1;
                            $stats['bot_ips'][$ip] = true;
                        } 
                        else { $userAgentInfo = parseUserAgent($userAgent); $stats['browsers'][$userAgentInfo['browser']] = ($stats['browsers'][$userAgentInfo['browser']] ?? 0) + 1; $stats['os'][$userAgentInfo['os']] = ($stats['os'][$userAgentInfo['os']] ?? 0) + 1; }
                    }
                    fclose($agg_handle);
                }
            }
        }

        if (empty($stats['processed_files'])) $stats['error'] = 'No log files matching the pattern found.';

        arsort($stats['ips']); arsort($stats['ip_groups']); arsort($stats['pages']); arsort($stats['browsers']); arsort($stats['os']); arsort($stats['known_bots']); arsort($stats['user_agents']);
        
        // Create structured array for User Agent table JS
        foreach ($stats['user_agents'] as $ua => $count) {
            $stats['user_agents_structured'][] = [
                'ua' => $ua,
                'count' => $count,
                'isBot' => isKnownBot($ua)
            ];
        }

        $top_ip_groups = array_keys(array_slice($stats['ip_groups'], 0, 20, true));
        $filtered_active_ips = [];
        $bot_ips = $stats['bot_ips'] ?? [];
        foreach ($stats['ips'] as $ip => $count) {
            if (isset($bot_ips[$ip])) continue; // Exclude known bot IPs
            $ip_parts = explode('.', $ip); $ip_group = (count($ip_parts) === 4) ? $ip_parts[0].'.'.$ip_parts[1].'.X.X' : null;
            if (!$ip_group || !in_array($ip_group, $top_ip_groups)) $filtered_active_ips[$ip] = $count;
        }
        $stats['filtered_ips'] = $filtered_active_ips;

    } catch (Throwable $e) {
        $stats['error'] = "A critical error occurred: " . $e->getMessage();
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>PHP Log Analyzer</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/chartjs-adapter-date-fns/dist/chartjs-adapter-date-fns.bundle.min.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/chartjs-plugin-zoom/dist/chartjs-plugin-zoom.min.js"></script>
    <style>
        body { font-family: 'Inter', sans-serif; }
        @import url('https://rsms.me/inter/inter.css');
        .chart-container { position: relative; height: 400px; width: 100%; }
        #logTable tbody tr:hover, #userAgentTable tbody tr:hover { background-color: #f9fafb; }
        .sortable-header { cursor: pointer; }
        .sortable-header:hover { color: #2563eb; }
        .sort-icon { display: inline-block; width: 1em; text-align: center; }
        .toggle-btn-active {
            background-color: #3b82f6;
            color: white;
        }
    </style>
</head>
<body class="bg-gray-100">

    <?php if (isset($_SESSION['loggedin']) && $_SESSION['loggedin'] === true): ?>
        <!-- Logged-in Dashboard View -->
        <div class="min-h-screen">
            <header class="bg-white shadow-sm sticky top-0 z-10">
                <div class="max-w-full mx-auto py-4 px-4 sm:px-6 lg:px-8 flex justify-between items-center">
                    <h1 class="text-2xl font-bold text-gray-900">Log Analysis Dashboard</h1>
                    <a href="?logout=true" class="inline-flex items-center px-4 py-2 border border-transparent text-sm font-medium rounded-md text-red-700 bg-red-100 hover:bg-red-200 focus:outline-none focus:ring-2 focus:ring-offset-2 focus:ring-red-500">
                        Logout
                    </a>
                </div>
            </header>

            <main class="max-w-full mx-auto py-6 sm:px-6 lg:px-8">
                <?php if ($stats['error']): ?>
                    <div class="bg-red-100 border-l-4 border-red-500 text-red-700 p-4 rounded-md mb-6" role="alert">
                        <p class="font-bold">Error</p>
                        <p><?php echo htmlspecialchars($stats['error']); ?></p>
                    </div>
                <?php else: ?>
                    <!-- Stats Cards -->
                    <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-6 mb-6">
                        <?php
                        $icon_requests = '<svg xmlns="http://www.w3.org/2000/svg" class="h-8 w-8 text-blue-500" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 19v-6a2 2 0 00-2-2H5a2 2 0 00-2 2v6a2 2 0 002 2h2a2 2 0 002-2zm0 0V9a2 2 0 012-2h2a2 2 0 012 2v10m-6 0a2 2 0 002 2h2a2 2 0 002-2m0 0V5a2 2 0 012-2h2a2 2 0 012 2v14a2 2 0 01-2 2h-2a2 2 0 01-2-2z" /></svg>';
                        $icon_ips = '<svg xmlns="http://www.w3.org/2000/svg" class="h-8 w-8 text-green-500" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M21 12a9 9 0 01-9 9m9-9a9 9 0 00-9-9m9 9H3m9 9a9 9 0 01-9-9m9 9V3m0 18a9 9 0 009-9m-9 9a9 9 0 00-9-9" /></svg>';
                        $icon_pages = '<svg xmlns="http://www.w3.org/2000/svg" class="h-8 w-8 text-purple-500" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M7 21h10a2 2 0 002-2V9.414a1 1 0 00-.293-.707l-5.414-5.414A1 1 0 0012.586 3H7a2 2 0 00-2 2v14a2 2 0 002 2z" /></svg>';
                        $icon_bots = '<svg xmlns="http://www.w3.org/2000/svg" class="h-8 w-8 text-red-500" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 10l4.553-2.276A1 1 0 0121 8.618v6.764a1 1 0 01-1.447.894L15 14M5 18h8a2 2 0 002-2V8a2 2 0 00-2-2H5a2 2 0 00-2 2v8a2 2 0 002 2z" /></svg>';
                        $icon_files = '<svg xmlns="http://www.w3.org/2000/svg" class="h-8 w-8 text-indigo-500" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 11H5m14 0a2 2 0 012 2v6a2 2 0 01-2 2H5a2 2 0 01-2-2v-6a2 2 0 012-2m14 0V9a2 2 0 00-2-2M5 11V9a2 2 0 012-2m0 0V5a2 2 0 012-2h6a2 2 0 012 2v2M7 7h10" /></svg>';
                        
                        renderCard('Total Requests', number_format($stats['total_requests']), $icon_requests);
                        renderCard('Unique IPs', number_format(count($stats['ips'])), $icon_ips);
                        renderCard('Unique Pages', number_format(count($stats['pages'])), $icon_pages);
                        renderCard('Known Bot Requests', number_format($stats['known_bot_requests']), $icon_bots);
                        renderCard('Processed Log Files', count($stats['processed_files']), $icon_files);
                        ?>
                    </div>

                    <!-- Charts Section -->
                    <div class="space-y-6">
                        <div class="bg-white rounded-lg shadow-md p-6">
                            <div class="flex justify-between items-center mb-1">
                                <h3 class="text-xl font-semibold text-gray-700">Activity Over Time</h3>
                                <div class="flex items-center gap-4">
                                    <div class="inline-flex rounded-md shadow-sm" role="group">
                                        <button type="button" id="viewByRequestsBtn" class="toggle-btn-active px-4 py-2 text-sm font-medium border border-gray-200 rounded-l-lg hover:bg-gray-100 hover:text-blue-700 focus:z-10 focus:ring-2 focus:ring-blue-700">
                                            By Requests
                                        </button>
                                        <button type="button" id="viewBySizeBtn" class="px-4 py-2 text-sm font-medium bg-white border-t border-b border-r border-gray-200 rounded-r-md hover:bg-gray-100 hover:text-blue-700 focus:z-10 focus:ring-2 focus:ring-blue-700">
                                            By Size (MB)
                                        </button>
                                    </div>
                                    <button type="button" id="resetZoomBtn" class="px-4 py-2 text-sm font-medium text-gray-900 bg-white border border-gray-200 rounded-lg hover:bg-gray-100 hover:text-blue-700 focus:z-10 focus:ring-2 focus:ring-blue-700">Reset Zoom</button>
                                </div>
                            </div>
                            <p class="text-sm text-gray-500 mb-4">Use mouse wheel to zoom, click and drag to pan.</p>
                            <div class="chart-container"><canvas id="requestsOverTimeChart"></canvas></div>
                        </div>
                    </div>

                    <!-- Bot & High Volume Analysis -->
                    <div class="space-y-6 mt-8">
                        <h2 class="text-2xl font-bold text-gray-800 border-b pb-2">High Volume & Bot Analysis</h2>
                        <div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
                            <?php
                            renderTable('Top 20 IP Groups (Class B)', array_slice($stats['ip_groups'], 0, 20), ['Rank', 'IP Subnet', 'Requests'], 'ip-group');
                            renderTable('Top 20 Active IPs (Human Traffic)', array_slice($stats['filtered_ips'], 0, 20), ['Rank', 'IP Address', 'Requests'], 'ip');
                            ?>
                        </div>
                        <div class="mt-6">
                             <?php
                            renderTable('Identified Bots (by User-Agent)', array_slice($stats['known_bots'], 0, 20), ['Rank', 'Bot User-Agent', 'Requests'], 'user-agent');
                            ?>
                        </div>
                    </div>

                    <!-- User Agent Analysis -->
                    <div class="mt-8 bg-white rounded-lg shadow-md p-6">
                        <h2 class="text-2xl font-bold text-gray-800 mb-4">User-Agent Analysis</h2>
                        <div class="flex flex-col sm:flex-row justify-between items-center mb-4 gap-4">
                            <input type="text" id="userAgentSearch" placeholder="Search user agents..." class="w-full sm:w-1/3 px-3 py-2 border border-gray-300 rounded-md focus:outline-none focus:ring-blue-500 focus:border-blue-500">
                            <div class="flex items-center gap-2">
                                <button id="prevUaPage" class="px-4 py-2 bg-blue-500 text-white rounded-md hover:bg-blue-600 disabled:bg-gray-300">&larr; Previous</button>
                                <span id="uaPageInfo" class="text-gray-700 font-medium"></span>
                                <input type="number" id="uaPageInput" class="w-20 px-2 py-1 border border-gray-300 rounded-md text-center">
                                <button id="uaGoBtn" class="px-4 py-2 bg-gray-200 text-gray-700 rounded-md hover:bg-gray-300">Go</button>
                                <button id="nextUaPage" class="px-4 py-2 bg-blue-500 text-white rounded-md hover:bg-blue-600 disabled:bg-gray-300">Next &rarr;</button>
                            </div>
                        </div>
                        <div class="overflow-x-auto">
                            <table id="userAgentTable" class="min-w-full divide-y divide-gray-200">
                                <thead class="bg-gray-50">
                                    <tr>
                                        <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider sortable-header" data-sort-ua="ua">User Agent<span class="sort-icon-ua"></span></th>
                                        <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider sortable-header" data-sort-ua="count">Requests<span class="sort-icon-ua"></span></th>
                                        <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider sortable-header" data-sort-ua="isBot">Bot<span class="sort-icon-ua"></span></th>
                                    </tr>
                                </thead>
                                <tbody class="bg-white divide-y divide-gray-200">
                                    <!-- User Agent data will be inserted here by JavaScript -->
                                </tbody>
                            </table>
                        </div>
                    </div>
                    
                    <!-- Raw Log Data Viewer -->
                    <div class="mt-8 bg-white rounded-lg shadow-md p-6">
                        <h2 class="text-2xl font-bold text-gray-800 mb-4">Raw Log Data Viewer</h2>
                        <div class="flex flex-col sm:flex-row justify-between items-center mb-4 gap-4">
                            <input type="text" id="logSearch" placeholder="Search logs..." class="w-full sm:w-1/3 px-3 py-2 border border-gray-300 rounded-md focus:outline-none focus:ring-blue-500 focus:border-blue-500">
                            <div class="flex items-center gap-2">
                                <button id="prevPage" class="px-4 py-2 bg-blue-500 text-white rounded-md hover:bg-blue-600 disabled:bg-gray-300">&larr; Previous</button>
                                <span id="pageInfo" class="text-gray-700 font-medium"></span>
                                <input type="number" id="logPageInput" class="w-20 px-2 py-1 border border-gray-300 rounded-md text-center">
                                <button id="logGoBtn" class="px-4 py-2 bg-gray-200 text-gray-700 rounded-md hover:bg-gray-300">Go</button>
                                <button id="nextPage" class="px-4 py-2 bg-blue-500 text-white rounded-md hover:bg-blue-600 disabled:bg-gray-300">Next &rarr;</button>
                            </div>
                        </div>
                        <div class="overflow-x-auto">
                            <table id="logTable" class="min-w-full divide-y divide-gray-200">
                                <thead class="bg-gray-50">
                                    <tr>
                                        <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider sortable-header" data-sort="ip">IP Address<span class="sort-icon"></span></th>
                                        <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider sortable-header" data-sort="datetime">Timestamp<span class="sort-icon"></span></th>
                                        <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider sortable-header" data-sort="request">Request<span class="sort-icon"></span></th>
                                        <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider sortable-header" data-sort="status">Status<span class="sort-icon"></span></th>
                                        <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider sortable-header" data-sort="size">Size<span class="sort-icon"></span></th>
                                        <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider sortable-header" data-sort="userAgent">User Agent<span class="sort-icon"></span></th>
                                    </tr>
                                </thead>
                                <tbody class="bg-white divide-y divide-gray-200">
                                    <!-- Log data will be inserted here by JavaScript -->
                                </tbody>
                            </table>
                        </div>
                    </div>
                <?php endif; ?>
            </main>
        </div>
        
        <script>
            document.addEventListener('DOMContentLoaded', function() {
                
                let requestsChart;
                let allLogs = [];
                let timeDataByCount = {};
                let timeDataBySize = {};
                const allUserAgents = <?php echo json_encode($stats['user_agents_structured'] ?? []); ?>;

                // --- Raw Log Viewer Logic ---
                const logTableBody = document.querySelector('#logTable tbody');
                const searchInput = document.getElementById('logSearch');
                const prevButton = document.getElementById('prevPage');
                const nextButton = document.getElementById('nextPage');
                const pageInfo = document.getElementById('pageInfo');
                const logPageInput = document.getElementById('logPageInput');
                const logGoBtn = document.getElementById('logGoBtn');
                const logTableHeaders = document.querySelectorAll('#logTable .sortable-header');

                let currentPage = 1;
                const rowsPerPage = 25;
                let filteredLogs = [];
                let sortState = { column: 'datetime', direction: 'desc' };
                
                // --- User Agent Table Logic ---
                const uaTableBody = document.querySelector('#userAgentTable tbody');
                const uaSearchInput = document.getElementById('userAgentSearch');
                const prevUaButton = document.getElementById('prevUaPage');
                const nextUaButton = document.getElementById('nextUaPage');
                const uaPageInfo = document.getElementById('uaPageInfo');
                const uaPageInput = document.getElementById('uaPageInput');
                const uaGoBtn = document.getElementById('uaGoBtn');
                const uaTableHeaders = document.querySelectorAll('#userAgentTable .sortable-header');

                let currentUaPage = 1;
                const uaRowsPerPage = 15;
                let filteredUserAgents = [...allUserAgents];
                let sortStateUa = { column: 'count', direction: 'desc' };


                const escapeHtml = (unsafe) => unsafe.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#039;");

                function displayLogs() {
                    logTableBody.innerHTML = '';
                    const totalPages = Math.ceil(filteredLogs.length / rowsPerPage);
                    currentPage = Math.max(1, Math.min(currentPage, totalPages));

                    const start = (currentPage - 1) * rowsPerPage;
                    const end = start + rowsPerPage;
                    const paginatedLogs = filteredLogs.slice(start, end);

                    for (const log of paginatedLogs) {
                        const row = document.createElement('tr');
                        const utcDate = new Date(log.datetime);
                        const localFormattedDate = utcDate.toLocaleString([], {
                            year: 'numeric', month: '2-digit', day: '2-digit',
                            hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false
                        }).replace(/,/, '');

                        row.innerHTML = `
                            <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-800">${escapeHtml(log.ip)}</td>
                            <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-500">${escapeHtml(localFormattedDate)}</td>
                            <td class="px-6 py-4 whitespace-normal text-sm text-gray-800 break-all">${escapeHtml(log.request)}</td>
                            <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-500">${escapeHtml(log.status)}</td>
                            <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-500">${log.size}</td>
                            <td class="px-6 py-4 whitespace-normal text-sm text-gray-500 break-all">${escapeHtml(log.userAgent)}</td>
                        `;
                        logTableBody.appendChild(row);
                    }
                    
                    pageInfo.textContent = `Page ${totalPages > 0 ? currentPage : 0} of ${totalPages}`;
                    prevButton.disabled = currentPage === 1;
                    nextButton.disabled = currentPage === totalPages || totalPages === 0;
                }
                
                function updateSortIcons() {
                    logTableHeaders.forEach(header => {
                        const icon = header.querySelector('.sort-icon');
                        if (header.dataset.sort === sortState.column) {
                            icon.textContent = sortState.direction === 'asc' ? '↑' : '↓';
                        } else {
                            icon.textContent = '';
                        }
                    });
                }

                function sortLogs() {
                    const { column, direction } = sortState;
                    const dir = direction === 'asc' ? 1 : -1;

                    filteredLogs.sort((a, b) => {
                        const valA = a[column];
                        const valB = b[column];

                        if (column === 'size' || column === 'status') {
                            return (Number(valA) - Number(valB)) * dir;
                        }
                        return String(valA).localeCompare(String(valB)) * dir;
                    });
                }
                
                function createOrUpdateRequestsChart(logs) {
                    timeDataByCount = {};
                    timeDataBySize = {};
                    for (const log of logs) {
                        const date = new Date(log.datetime);
                        if (isNaN(date)) continue;
                        const timeKey = date.toISOString().substring(0, 14) + '00:00Z';
                        timeDataByCount[timeKey] = (timeDataByCount[timeKey] || 0) + 1;
                        timeDataBySize[timeKey] = (timeDataBySize[timeKey] || 0) + log.size;
                    }
                    
                    if (!requestsChart) {
                        const requestsCtx = document.getElementById('requestsOverTimeChart')?.getContext('2d');
                        if (requestsCtx) {
                            requestsChart = new Chart(requestsCtx, {
                                type: 'bar',
                                data: { labels: [], datasets: [{ label: 'Requests', data: [] }] },
                                options: { 
                                    responsive: true, maintainAspectRatio: false, 
                                    scales: { 
                                        x: { type: 'time', time: { unit: 'hour', tooltipFormat: 'MMM d, yyyy, h a', displayFormats: { hour: 'MMM d, h a' } }, title: { display: true, text: 'Date' } },
                                        y: { beginAtZero: true, title: { display: true, text: 'Number of Requests' } } 
                                    }, 
                                    plugins: { 
                                        legend: { display: false },
                                        tooltip: {
                                            callbacks: {
                                                label: function(context) {
                                                    let label = context.dataset.label || '';
                                                    if (label) { label += ': '; }
                                                    if (context.parsed.y !== null) {
                                                        label += context.parsed.y.toFixed(2);
                                                    }
                                                    return label;
                                                }
                                            }
                                        },
                                        zoom: {
                                            pan: { enabled: true, mode: 'x', onPanComplete: ({chart}) => chart.update('none') },
                                            zoom: { wheel: { enabled: true }, pinch: { enabled: true }, mode: 'x', onZoomComplete: ({chart}) => chart.update('none') }
                                        }
                                    } 
                                }
                            });
                        }
                    }
                    
                    updateChartDataView('requests'); // Set default view
                }

                function updateChartDataView(mode) {
                    if (!requestsChart) return;
                    
                    const viewByRequestsBtn = document.getElementById('viewByRequestsBtn');
                    const viewBySizeBtn = document.getElementById('viewBySizeBtn');

                    if (mode === 'requests') {
                        const sortedKeys = Object.keys(timeDataByCount).sort();
                        requestsChart.data.labels = sortedKeys;
                        requestsChart.data.datasets[0].data = sortedKeys.map(key => timeDataByCount[key]);
                        requestsChart.data.datasets[0].label = 'Requests';
                        requestsChart.options.scales.y.title.text = 'Number of Requests';
                        requestsChart.options.plugins.tooltip.callbacks.label = (context) => `Requests: ${context.parsed.y}`;
                        
                        viewByRequestsBtn.classList.add('toggle-btn-active');
                        viewBySizeBtn.classList.remove('toggle-btn-active');

                        } else { // mode === 'size'
                        const sortedKeys = Object.keys(timeDataBySize).sort();
                        requestsChart.data.labels = sortedKeys;
                        requestsChart.data.datasets[0].data = sortedKeys.map(key => (timeDataBySize[key] / (1024 * 1024)).toFixed(2));
                        requestsChart.data.datasets[0].label = 'Size (MB)';
                        requestsChart.options.scales.y.title.text = 'Download Size (MB)';
                        requestsChart.options.plugins.tooltip.callbacks.label = (context) => `Size: ${context.parsed.y} MB`;
                        
                        viewBySizeBtn.classList.add('toggle-btn-active');
                        viewByRequestsBtn.classList.remove('toggle-btn-active');
                    }
                    requestsChart.update();
                }

                function filterAndDisplay() {
                    const searchTerm = searchInput.value.toLowerCase();
                    filteredLogs = allLogs.filter(log => {
                        if (searchInput.dataset.filterType === 'ip-group') {
                            const group = searchInput.dataset.filterValue.replace('.X.X', '');
                            return log.ip.startsWith(group);
                        }
                        if (searchInput.dataset.filterType === 'user-agent') {
                             return log.userAgent.toLowerCase().includes(searchTerm);
                        }
                        return Object.values(log).some(value => 
                            String(value).toLowerCase().includes(searchTerm)
                        );
                    });
                    sortLogs();
                    currentPage = 1;
                    displayLogs();
                    createOrUpdateRequestsChart(filteredLogs); // Update chart with filtered data
                }

                // --- IndexedDB Logic ---
                const dbName = 'LogAnalyzerDB';
                let db;

                function openDB() {
                    return new Promise((resolve, reject) => {
                        const request = indexedDB.open(dbName, 1);
                        request.onerror = () => reject("Error opening IndexedDB");
                        request.onsuccess = () => {
                            db = request.result;
                            resolve(db);
                        };
                        request.onupgradeneeded = (event) => {
                            const db = event.target.result;
                            db.createObjectStore('log_files', { keyPath: 'file' });
                        };
                    });
                }

                async function loadData() {
                    logTableBody.innerHTML = '<tr><td colspan="6" class="text-center p-8 text-gray-500">Loading raw log data...</td></tr>';
                    try {
                        await openDB();
                        const manifestResponse = await fetch('?data=manifest&v=' + new Date().getTime());
                        if (!manifestResponse.ok) throw new Error('Failed to fetch manifest');
                        const manifest = await manifestResponse.json();

                        // Sort manifest from newest to oldest to prioritize recent data
                        manifest.sort((a, b) => b.file.localeCompare(a.file));

                        const transaction = db.transaction('log_files', 'readwrite');
                        const store = transaction.objectStore('log_files');
                        const existingFiles = await new Promise((resolve) => {
                            const req = store.getAll();
                            req.onsuccess = () => resolve(req.result);
                            req.onerror = () => resolve([]);
                        });
                        
                        const existingFileMap = new Map(existingFiles.map(f => [f.file, f.mtime]));
                        const filesToFetch = manifest.filter(f => existingFileMap.get(f.file) !== f.mtime);
                        
                        const totalFilesToFetch = filesToFetch.length;
                        let filesFetched = 0;

                        // Sequentially fetch and process new/updated files
                        for (const fileInfo of filesToFetch) {
                            filesFetched++;
                            const percentage = totalFilesToFetch > 0 ? Math.round((filesFetched / totalFilesToFetch) * 100) : 100;
                            logTableBody.innerHTML = `<tr><td colspan="6" class="text-center p-8 text-gray-500">Loading ${escapeHtml(fileInfo.file)}... (${percentage}%)</td></tr>`;
                            
                            const res = await fetch(`cache/${fileInfo.file}?v=${fileInfo.mtime}`);
                            if (!res.ok) throw new Error(`Failed to fetch ${fileInfo.file}`);
                            const text = await res.text();
                            const data = text.trim().split('\n').map(line => JSON.parse(line));
                            const fileData = { ...fileInfo, data };
                            
                            const updateTx = db.transaction('log_files', 'readwrite');
                            const updateStore = updateTx.objectStore('log_files');
                            updateStore.put(fileData);
                            await new Promise(resolve => updateTx.oncomplete = resolve);
                        }

                        // Load all data from IndexedDB for display
                        const finalTx = db.transaction('log_files', 'readonly');
                        const finalStore = finalTx.objectStore('log_files');
                        const allDbFiles = await new Promise(resolve => {
                            const req = finalStore.getAll();
                            req.onsuccess = () => resolve(req.result);
                        });

                        allLogs = allDbFiles.flatMap(f => f.data);
                        filteredLogs = [...allLogs];
                        
                        if (allLogs.length > 0) {
                            createOrUpdateRequestsChart(allLogs); // Initial chart render
                            sortLogs();
                            updateSortIcons();
                            displayLogs();
                        } else {
                            logTableBody.innerHTML = '<tr><td colspan="6" class="text-center p-8 text-gray-500">No raw log data found.</td></tr>';
                        }

                    } catch (error) {
                        console.error('Error fetching or parsing log data:', error);
                        logTableBody.innerHTML = `<tr><td colspan="6" class="text-center p-8 text-red-500">Failed to load raw log data. Error: ${error.message}</td></tr>`;
                    }
                }

                loadData();

                searchInput.addEventListener('input', () => {
                    delete searchInput.dataset.filterType;
                    delete searchInput.dataset.filterValue;
                    filterAndDisplay();
                });

                document.querySelectorAll('tr[data-filter-type]').forEach(row => {
                    row.addEventListener('click', (e) => {
                        e.stopPropagation();
                        const filterType = row.dataset.filterType;
                        const filterValue = row.dataset.filterValue;
                        searchInput.dataset.filterType = filterType;
                        searchInput.dataset.filterValue = filterValue;
                        if (filterType === 'ip-group') searchInput.value = `group:${filterValue}`;
                        else searchInput.value = filterValue;
                        filterAndDisplay();
                    });
                });
                
                logTableHeaders.forEach(header => {
                    header.addEventListener('click', () => {
                        const column = header.dataset.sort;
                        if (sortState.column === column) {
                            sortState.direction = sortState.direction === 'asc' ? 'desc' : 'asc';
                        } else {
                            sortState.column = column;
                            sortState.direction = 'asc';
                        }
                        updateSortIcons();
                        sortLogs();
                        displayLogs();
                    });
                });

                prevButton.addEventListener('click', () => {
                    if (currentPage > 1) { currentPage--; displayLogs(); }
                });

                nextButton.addEventListener('click', () => {
                    const totalPages = Math.ceil(filteredLogs.length / rowsPerPage);
                    if (currentPage < totalPages) { currentPage++; displayLogs(); }
                });
                
                logGoBtn.addEventListener('click', () => {
                    const totalPages = Math.ceil(filteredLogs.length / rowsPerPage);
                    let page = parseInt(logPageInput.value, 10);
                    if (!isNaN(page) && page >= 1 && page <= totalPages) {
                        currentPage = page;
                        displayLogs();
                    }
                    logPageInput.value = '';
                });
                
                logPageInput.addEventListener('keyup', (event) => {
                    if (event.key === 'Enter') {
                        logGoBtn.click();
                    }
                });

                document.getElementById('viewByRequestsBtn').addEventListener('click', () => updateChartDataView('requests'));
                document.getElementById('viewBySizeBtn').addEventListener('click', () => updateChartDataView('size'));
                document.getElementById('resetZoomBtn').addEventListener('click', () => {
                    if(requestsChart) {
                        requestsChart.resetZoom();
                    }
                });

                // --- User Agent Table Functions ---
                function displayUserAgents() {
                    uaTableBody.innerHTML = '';
                    const totalPages = Math.ceil(filteredUserAgents.length / uaRowsPerPage);
                    currentUaPage = Math.max(1, Math.min(currentUaPage, totalPages));

                    const start = (currentUaPage - 1) * uaRowsPerPage;
                    const end = start + uaRowsPerPage;
                    const paginatedUAs = filteredUserAgents.slice(start, end);

                    for (const item of paginatedUAs) {
                        const row = document.createElement('tr');
                        row.className = 'cursor-pointer hover:bg-blue-50';
                        const botBadge = item.isBot 
                            ? '<span class="px-2 inline-flex text-xs leading-5 font-semibold rounded-full bg-red-100 text-red-800">Yes</span>'
                            : '<span class="px-2 inline-flex text-xs leading-5 font-semibold rounded-full bg-green-100 text-green-800">No</span>';

                        row.innerHTML = `
                            <td class="px-6 py-4 whitespace-normal text-sm text-gray-800 break-all">${escapeHtml(item.ua)}</td>
                            <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-500">${item.count}</td>
                            <td class="px-6 py-4 whitespace-nowrap text-sm">${botBadge}</td>
                        `;
                        row.addEventListener('click', () => {
                            searchInput.dataset.filterType = 'user-agent';
                            searchInput.value = item.ua;
                            filterAndDisplay();
                            document.getElementById('logTable').scrollIntoView({ behavior: 'smooth' });
                        });
                        uaTableBody.appendChild(row);
                    }
                    
                    uaPageInfo.textContent = `Page ${totalPages > 0 ? currentUaPage : 0} of ${totalPages}`;
                    prevUaButton.disabled = currentUaPage === 1;
                    nextUaButton.disabled = currentUaPage === totalPages || totalPages === 0;
                }

                function sortUserAgents() {
                    const { column, direction } = sortStateUa;
                    const dir = direction === 'asc' ? 1 : -1;
                    filteredUserAgents.sort((a, b) => {
                        const valA = a[column];
                        const valB = b[column];
                        if (column === 'count') {
                            return (Number(valA) - Number(valB)) * dir;
                        }
                        if (column === 'isBot') {
                            return (a.isBot === b.isBot) ? 0 : a.isBot ? -1 * dir : 1 * dir;
                        }
                        return String(valA).localeCompare(String(valB)) * dir;
                    });
                }
                
                function updateUaSortIcons() {
                    uaTableHeaders.forEach(header => {
                        const icon = header.querySelector('.sort-icon-ua');
                        if (header.dataset.sortUa === sortStateUa.column) {
                            icon.textContent = sortStateUa.direction === 'asc' ? '↑' : '↓';
                        } else {
                            icon.textContent = '';
                        }
                    });
                }
                
                uaSearchInput.addEventListener('input', () => {
                    const searchTerm = uaSearchInput.value.toLowerCase();
                    filteredUserAgents = allUserAgents.filter(item => item.ua.toLowerCase().includes(searchTerm));
                    sortUserAgents();
                    currentUaPage = 1;
                    displayUserAgents();
                });
                
                uaTableHeaders.forEach(header => {
                    header.addEventListener('click', () => {
                        const column = header.dataset.sortUa;
                        if (sortStateUa.column === column) {
                            sortStateUa.direction = sortStateUa.direction === 'asc' ? 'desc' : 'asc';
                        } else {
                            sortStateUa.column = column;
                            sortStateUa.direction = 'asc';
                        }
                        updateUaSortIcons();
                        sortUserAgents();
                        displayUserAgents();
                    });
                });

                prevUaButton.addEventListener('click', () => {
                    if (currentUaPage > 1) { currentUaPage--; displayUserAgents(); }
                });

                nextUaButton.addEventListener('click', () => {
                    const totalPages = Math.ceil(filteredUserAgents.length / uaRowsPerPage);
                    if (currentUaPage < totalPages) { currentUaPage++; displayUserAgents(); }
                });
                
                uaGoBtn.addEventListener('click', () => {
                    const totalPages = Math.ceil(filteredUserAgents.length / uaRowsPerPage);
                    let page = parseInt(uaPageInput.value, 10);
                    if (!isNaN(page) && page >= 1 && page <= totalPages) {
                        currentUaPage = page;
                        displayUserAgents();
                    }
                    uaPageInput.value = '';
                });
                
                uaPageInput.addEventListener('keyup', (event) => {
                    if (event.key === 'Enter') {
                        uaGoBtn.click();
                    }
                });

                // Initial display for User Agent table
                sortUserAgents();
                updateUaSortIcons();
                displayUserAgents();

                // --- Foldable Sections ---
                document.querySelectorAll('.foldable-header').forEach(header => {
                    header.addEventListener('click', () => {
                        const content = header.nextElementSibling;
                        const icon = header.querySelector('svg');
                        
                        content.classList.toggle('collapsed');
                        icon.classList.toggle('rotate-180');
                    });
                });


            });
        </script>

    <?php else: ?>
        <!-- Login Form View -->
        <div class="min-h-screen flex items-center justify-center bg-gray-50 py-12 px-4 sm:px-6 lg:px-8">
            <div class="max-w-md w-full space-y-8">
                <div>
                    <svg class="mx-auto h-12 w-auto text-blue-600" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" /></svg>
                    <h2 class="mt-6 text-center text-3xl font-extrabold text-gray-900">
                        Log Analyzer Login
                    </h2>
                </div>
                <form class="mt-8 space-y-6" action="<?php echo basename(__FILE__); ?>" method="POST">
                    <div class="rounded-md shadow-sm -space-y-px">
                        <div>
                            <label for="username" class="sr-only">Username</label>
                            <input id="username" name="username" type="text" required class="appearance-none rounded-none relative block w-full px-3 py-2 border border-gray-300 placeholder-gray-500 text-gray-900 rounded-t-md focus:outline-none focus:ring-blue-500 focus:border-blue-500 focus:z-10 sm:text-sm" placeholder="Username">
                        </div>
                        <div>
                            <label for="password" class="sr-only">Password</label>
                            <input id="password" name="password" type="password" autocomplete="current-password" required class="appearance-none rounded-none relative block w-full px-3 py-2 border border-gray-300 placeholder-gray-500 text-gray-900 rounded-b-md focus:outline-none focus:ring-blue-500 focus:border-blue-500 focus:z-10 sm:text-sm" placeholder="Password">
                        </div>
                    </div>
                    <?php if (isset($login_error)): ?>
                        <div class="bg-red-100 border border-red-400 text-red-700 px-4 py-3 rounded relative" role="alert">
                            <span class="block sm:inline"><?php echo $login_error; ?></span>
                        </div>
                    <?php endif; ?>
                    <div>
                        <button type="submit" class="group relative w-full flex justify-center py-2 px-4 border border-transparent text-sm font-medium rounded-md text-white bg-blue-600 hover:bg-blue-700 focus:outline-none focus:ring-2 focus:ring-offset-2 focus:ring-blue-500">
                            Sign in
                        </button>
                    </div>
                </form>
            </div>
        </div>
    <?php endif; ?>

</body>
</html>
