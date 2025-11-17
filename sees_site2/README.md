
# SEES — MySQL Version with Admin & Auditor Roles

## 1) Create MySQL schema (phpMyAdmin → SQL tab)
```sql
CREATE TABLE voters (
  id INT AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(100) NOT NULL,
  national_id VARCHAR(50) UNIQUE NOT NULL,
  pseudonym VARCHAR(50) NOT NULL
);

CREATE TABLE otps (
  national_id VARCHAR(50) PRIMARY KEY,
  code VARCHAR(6) NOT NULL,
  created_at BIGINT NOT NULL
);

CREATE TABLE receipts (
  id INT AUTO_INCREMENT PRIMARY KEY,
  voter_id INT NOT NULL,
  commitment VARCHAR(64) NOT NULL,
  nonce VARCHAR(32) NOT NULL,
  candidate VARCHAR(100) NOT NULL,
  created_at BIGINT NOT NULL,
  FOREIGN KEY (voter_id) REFERENCES voters(id)
);

CREATE TABLE blocks (
  idx INT PRIMARY KEY,
  timestamp BIGINT NOT NULL,
  prev_hash VARCHAR(64) NOT NULL,
  hash VARCHAR(64) NOT NULL,
  transactions TEXT NOT NULL
);

CREATE TABLE admins (
  id INT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(50) UNIQUE NOT NULL,
  password VARCHAR(255) NOT NULL
);

CREATE TABLE auditors (
  id INT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(50) UNIQUE NOT NULL,
  password VARCHAR(255) NOT NULL
);

INSERT INTO admins (username, password) VALUES ('admin', 'admin123');
INSERT INTO auditors (username, password) VALUES ('auditor', 'audit123');
```

> For production, store **password hashes** (e.g., bcrypt). Here we use plain text for demo simplicity.

## 2) Install requirements
```bash
pip install flask mysql-connector-python
```

## 3) Run
```bash
python app.py
```
Open http://127.0.0.1:5000

## 4) Logins
- **Voter:** National ID + OTP (simulated on screen)
- **Admin:** /admin/login  (admin / admin123)
- **Auditor:** /auditor/login  (auditor / audit123)

## 5) Pages
- Home, Register, Voter Login, Vote, Ledger, Verify, About
- Admin Dashboard: vote tallies + latest registered voters
- Auditor Dashboard: ledger audit result, block list, export JSON
