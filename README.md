log-analyzer/
├── README.md
├── requirements.txt
├── setup.py
├── .gitignore
│
├── src/
│   ├── __init__.py
│   ├── main.py                 # Main application entry
│   │
│   ├── ingestion/
│   │   ├── __init__.py
│   │   ├── service.py          # Multi-threaded ingestion
│   │   └── sources.py          # Log source adapters
│   │
│   ├── parsers/
│   │   ├── __init__.py
│   │   ├── base.py             # Abstract parser
│   │   ├── common_log.py       # Common log format parser
│   │   └── json_parser.py      # JSON log parser
│   │
│   ├── detection/
│   │   ├── __init__.py
│   │   ├── anomaly_detector.py # Core detection logic
│   │   └── algorithms.py       # Detection algorithms
│   │
│   ├── storage/
│   │   ├── __init__.py
│   │   ├── memory_store.py     # In-memory storage
│   │   └── models.py           # Data models
│   │
│   └── api/
│       ├── __init__.py
│       └── server.py           # REST API for dashboard
│
├── dashboard/
│   ├── index.html
│   ├── app.js                  # React dashboard
│   └── styles.css
│
├── tests/
│   ├── __init__.py
│   ├── test_parsers.py
│   ├── test_detection.py
│   ├── test_ingestion.py
│   └── test_integration.py
│
├── config/
│   ├── config.yaml
│   └── logging_config.yaml
│
├── examples/
│   ├── sample_logs.txt
│   ├── generate_logs.py
│   └── demo.py
│
└── docs/
    ├── ARCHITECTURE.md
    ├── API.md
    ├── ALGORITHMS.md
    └── DEPLOYMENT.md