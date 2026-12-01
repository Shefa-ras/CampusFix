# CampusFix – Campus Issue Management System

**A Web-Based Campus Issue Reporting and Management System**

Developed for: CSE Department Building, IIUC  
Technology: Python, Flask, SQLite, HTML, CSS, JavaScript

## 1. Project Overview

CampusFix is a web-based campus issue reporting and management system designed to improve the maintenance and management of facilities within the CSE Department Building.

The system allows students to report campus-related problems, track their reported issues, and participate in community voting. Administrators can manage reported issues, update their status, monitor student accounts, and maintain an organized issue resolution process.

## 2. Key Features

### Student Panel
- Student Registration and Login
- Report Campus Issues
- Select Issue Category, Floor, Room and Severity
- View and Track Submitted Reports
- Community Issue Voting
- Receive Notifications and Status Updates
- Manage Student Profile
- Change Account Password
- Upload Profile Picture

### Admin Panel
- Admin Dashboard with Statistics
- View and Manage All Reported Issues
- Update Issue Status
- Add Administrative Remarks
- Track Issue Status History
- Manage Student Accounts
- Activate and Deactivate Student Accounts
- View Database Overview
- Reports and Analytics

## 3. Technologies Used

| Component | Technology |
|---|---|
| Backend | Python |
| Framework | Flask |
| Frontend | HTML5, CSS3, JavaScript |
| Template Engine | Jinja2 |
| Database | SQLite |
| Authentication | Flask-Login |
| Password Security | Werkzeug Password Hashing |
| Development Environment | Kali Linux / VS Code |

## 4. Project Structure

```text
CampusFix/
│
├── app.py
├── database.py
├── promote_admin.py
├── requirements.txt
├── .gitignore
│
├── instance/
│   └── campusfix.db
│
├── static/
│   ├── css/
│   │   ├── admin.css
│   │   ├── student.css
│   │   └── style.css
│   └── images/
│
└── templates/
    ├── index.html
    ├── auth.html
    ├── admin/
    └── student/
```

## 5. Installation and Setup

### Step 1: Clone the Repository

```bash
git clone https://github.com/Shefa-ras/CampusFix.git
cd CampusFix
```

### Step 2: Create a Virtual Environment

```bash
python -m venv .venv
```

### Step 3: Activate Virtual Environment

**Linux / Kali Linux:**

```bash
source .venv/bin/activate
```

**Windows:**

```bash
.venv\Scripts\activate
```

### Step 4: Install Dependencies

```bash
pip install -r requirements.txt
```

### Step 5: Run the Application

```bash
python app.py
```

Open your browser and visit:

```text
http://127.0.0.1:5000
```

## 6. Database Information

CampusFix uses SQLite as its database management system.

The database stores:
- Student account information
- Reported campus issues
- Issue status and administrative remarks
- Community votes
- Notifications
- Issue status history

The project repository includes the shared SQLite database at `instance/campusfix.db`.

## 7. Administrator Account Setup

The project includes a utility script named `promote_admin.py` to promote an existing registered student account to administrator.

Run:

```bash
python promote_admin.py
```

Enter the registered student email and confirm the promotion.

## 8. Security Features

- Passwords are stored using secure password hashing.
- Role-based access control separates student and administrator permissions.
- Database queries use parameterized SQL.
- Sensitive configuration files are excluded from Git tracking.
- Students cannot access administrator-only routes.

## 9. Project Objective

The main objective of CampusFix is to provide a centralized and transparent platform for reporting, tracking, and managing campus maintenance issues.

It aims to improve communication between students and administrators, support prioritization of reported problems, and contribute to a better campus environment.

## 10. Developer

**Project Name:** CampusFix  
**Repository:** https://github.com/Shefa-ras/CampusFix  
**Target Area:** CSE Department Building, IIUC

---

*CampusFix – Report. Track. Improve.*
