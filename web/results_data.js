const DETECTION_RESULTS = [
  {
    "log_id": "101",
    "user_id": "user_rahul",
    "timestamp": "2026-12-01 09:15:00",
    "ip_address": "103.21.58.12",
    "country": "India",
    "device": "Chrome_Windows",
    "status": "SUCCESS",
    "risk_score": 0,
    "risk_level": "LOW",
    "is_suspicious": false,
    "reasons": []
  },
  {
    "log_id": "102",
    "user_id": "user_rahul",
    "timestamp": "2026-12-01 14:30:00",
    "ip_address": "103.21.58.12",
    "country": "India",
    "device": "Chrome_Windows",
    "status": "SUCCESS",
    "risk_score": 0,
    "risk_level": "LOW",
    "is_suspicious": false,
    "reasons": []
  },
  {
    "log_id": "103",
    "user_id": "user_rahul",
    "timestamp": "2026-12-01 14:45:00",
    "ip_address": "185.220.101.4",
    "country": "Russia",
    "device": "Unknown_Linux",
    "status": "SUCCESS",
    "risk_score": 90,
    "risk_level": "HIGH",
    "is_suspicious": true,
    "reasons": [
      "Suspicious device detected (Unknown_Linux)",
      "Impossible travel: India -> Russia in 0.25 hrs"
    ]
  },
  {
    "log_id": "104",
    "user_id": "user_priya",
    "timestamp": "2026-12-01 10:00:00",
    "ip_address": "49.36.128.45",
    "country": "India",
    "device": "Safari_iPhone",
    "status": "SUCCESS",
    "risk_score": 0,
    "risk_level": "LOW",
    "is_suspicious": false,
    "reasons": []
  },
  {
    "log_id": "105",
    "user_id": "user_priya",
    "timestamp": "2026-12-01 23:10:00",
    "ip_address": "49.36.128.45",
    "country": "India",
    "device": "Safari_iPhone",
    "status": "FAILED",
    "risk_score": 0,
    "risk_level": "LOW",
    "is_suspicious": false,
    "reasons": []
  },
  {
    "log_id": "106",
    "user_id": "user_priya",
    "timestamp": "2026-12-01 23:11:00",
    "ip_address": "49.36.128.45",
    "country": "India",
    "device": "Safari_iPhone",
    "status": "FAILED",
    "risk_score": 0,
    "risk_level": "LOW",
    "is_suspicious": false,
    "reasons": []
  },
  {
    "log_id": "107",
    "user_id": "user_priya",
    "timestamp": "2026-12-01 23:12:00",
    "ip_address": "49.36.128.45",
    "country": "India",
    "device": "Safari_iPhone",
    "status": "FAILED",
    "risk_score": 45,
    "risk_level": "MEDIUM",
    "is_suspicious": true,
    "reasons": [
      "High failed attempts (5 in last 1h)"
    ]
  },
  {
    "log_id": "108",
    "user_id": "user_amit",
    "timestamp": "2026-12-02 03:20:00",
    "ip_address": "14.139.82.10",
    "country": "India",
    "device": "Firefox_Ubuntu",
    "status": "SUCCESS",
    "risk_score": 25,
    "risk_level": "MEDIUM",
    "is_suspicious": true,
    "reasons": [
      "Unusual login hour (03:20)"
    ]
  },
  {
    "log_id": "109",
    "user_id": "user_neha",
    "timestamp": "2026-12-02 11:05:00",
    "ip_address": "122.161.50.88",
    "country": "India",
    "device": "Edge_Windows",
    "status": "SUCCESS",
    "risk_score": 0,
    "risk_level": "LOW",
    "is_suspicious": false,
    "reasons": []
  },
  {
    "log_id": "110",
    "user_id": "user_neha",
    "timestamp": "2026-12-02 11:20:00",
    "ip_address": "45.133.1.99",
    "country": "Brazil",
    "device": "Tor_Browser",
    "status": "FAILED",
    "risk_score": 100,
    "risk_level": "HIGH",
    "is_suspicious": true,
    "reasons": [
      "High failed attempts (4 in last 1h)",
      "Suspicious device detected (Tor_Browser)",
      "Impossible travel: India -> Brazil in 0.25 hrs"
    ]
  }
];
