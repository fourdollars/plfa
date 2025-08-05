# PHP Log File Analyzer

This is a simple but powerful PHP-based log file analyzer. It provides a web-based interface to view and analyze server access logs.

## Features

*   **Dashboard:** A comprehensive dashboard with key metrics like total requests, unique IPs, unique pages, and known bot requests.
*   **Charts:** An interactive chart to visualize server activity over time, with the ability to view data by the number of requests or by the size of the data transferred.
*   **High Volume & Bot Analysis:** Tables to identify high-volume IP groups, active human traffic, and identified bots.
*   **User-Agent Analysis:** A searchable and sortable table of all user agents.
*   **Raw Log Viewer:** A paginated, searchable, and sortable table of the raw log data.
*   **Login System:** A simple login system to protect the dashboard.
*   **Caching:** Caches processed log data for faster loading times.

## Screenshots

### Login Page
![Login Page](login.png)

### Main Dashboard & Charts
![Chart](chart.png)

### User-Agent Analysis
![User-Agent Analysis](user-agent.png)

### Raw Log Data
![Raw Log Data](raw-log.png)

## How it works

The script reads `access.log` files (including gzipped archives), parses them, and stores the processed data in a `cache` directory in JSONL format. The dashboard then reads from these cache files to display the analytics. It uses a simple login system to protect the dashboard.

The bot detection logic is based on a set of rules, including User-Agent string matching and other heuristics.

## Log Format

The script is designed to parse log files in the Common Log Format (CLF), with the addition of the User-Agent string. Here are some examples of the expected format:

```
146.174.190.18 - - [04/Aug/2025:00:38:04 -0700] "GET /forum/search.php?author_id=9171&sr=posts HTTP/1.1" 200 7671 "-" "Mozilla/5.0 (X11; CrOS i686 12.433.109) AppleWebKit/534.30 (KHTML, like Gecko) Chrome/12.0.742.93 Safari/534.30"
146.174.196.187 - - [04/Aug/2025:00:38:27 -0700] "GET /forum/search.php?author_id=9046&sr=posts HTTP/1.1" 200 7671 "-" "Mozilla/5.0 (Windows NT 5.1) AppleWebKit/536.3 (KHTML, like Gecko) Chrome/19.0.1063.0 Safari/536.3"
146.174.198.175 - - [04/Aug/2025:00:38:55 -0700] "GET /forum/search.php?author_id=9014&sr=posts HTTP/1.1" 200 7671 "-" "Mozilla/5.0 (X11; U; Linux i686; en-US) AppleWebKit/532.2 (KHTML, like Gecko) Chrome/4.0.222.5 Safari/532.2"
146.174.194.179 - - [04/Aug/2025:00:39:31 -0700] "GET /forum/search.php?author_id=9306&sr=posts HTTP/1.1" 200 7671 "-" "Mozilla/5.0 (Macintosh; U; Intel Mac OS X 10_6_4; en-US) AppleWebKit/534.16 (KHTML, like Gecko) Chrome/10.0.648.0 Safari/534.16"
146.174.180.75 - - [04/Aug/2025:00:42:14 -0700] "GET /forum/search.php?author_id=9254&sr=posts HTTP/1.1" 200 7671 "-" "Mozilla/5.0 (Windows NT 5.1) AppleWebKit/535.1 (KHTML, like Gecko) Chrome/14.0.810.0 Safari/535.1"
```

## Dependencies

*   PHP
*   Tailwind CSS (via CDN)
*   Chart.js (via CDN)
*   date-fns (via CDN)

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
