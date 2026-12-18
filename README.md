# TravelGo — Unified Cloud Travel Booking Platform on AWS

**TravelGo** is a beginner-friendly, full-stack AWS cloud web application built with **Python (Flask)**, **Amazon DynamoDB**, **Amazon SNS**, **AWS IAM**, and **Amazon EC2**. Travellers can register, search across **buses, trains, flights, and hotels** in one portal, book seats/rooms atomically, cancel bookings with instant seat restoration, and receive real-time email alerts via Amazon SNS.

---

## Repository Structure

```text
TravelGo/
├── templates/
│   ├── base.html          # Shared layout, navigation, flash banners, responsive CSS
│   ├── index.html         # Home page with unified multi-modal search & featured trips
│   ├── search.html        # Filterable travel search & inline booking forms
│   ├── register.html      # Traveller registration with optional SNS alert opt-in
│   ├── login.html         # Secure session login
│   ├── dashboard.html     # Traveller booking history, cancellations, SNS status
│   └── admin.html         # Admin inventory management & booking summary
├── app.py                 # Complete single-file Flask backend + AWS Boto3 integrations + CLI
├── iam-policy.json        # Least-privilege IAM policy template for EC2 instance profile
├── requirements.txt       # Reproducible Python dependencies
├── .env.example           # Safe environment variable template
├── .gitignore             # Excludes .env, venv, __pycache__, keys, logs
└── README.md              # Project overview, setup, deployment & troubleshooting
```

---

## AWS Architecture & Services

| AWS Service | Purpose in TravelGo | Key Configuration |
|---|---|---|
| **Amazon EC2** | Hosts Flask + Gunicorn web application | Amazon Linux 2023 / Ubuntu, `t3.micro` (or `t2.micro`), IAM Instance Profile attached |
| **Amazon DynamoDB** | NoSQL storage for users, travel inventory, and bookings | On-Demand (`PAY_PER_REQUEST`) billing, GSIs (`CategoryIndex`, `UserBookingsIndex`), atomic `transact_write_items` |
| **Amazon SNS** | Queues booking confirmation and cancellation email alerts | Standard topic `TravelGo-Booking-Alerts` with per-recipient `FilterPolicy` |
| **AWS IAM** | Grants EC2 secure temporary credentials via Instance Profile | `TravelGo-EC2-Role` with least-privilege policy (`iam-policy.json`); zero hardcoded keys |

---

## Prerequisites

- An AWS account with permissions to create IAM roles/policies, DynamoDB tables, SNS topics, and EC2 instances (default Region: `us-east-1`).
- A GitHub account to store and deploy the source code.
- An SSH client (PowerShell/Terminal) and a `.pem` EC2 key pair.

---

## Quick AWS Setup Checklist (`us-east-1`)

Tag all supported resources with `Project=TravelGo`.

### 1. Create DynamoDB Tables (On-Demand Capacity)

1. **`TravelGo_Users`**
   - Partition key: `email` (`String`)
2. **`TravelGo_Inventory`**
   - Partition key: `item_id` (`String`)
   - Global Secondary Index (GSI): **`CategoryIndex`**
     - Partition key: `category` (`String`)
     - Sort key: `departure_date` (`String`)
     - Attribute projections: `All`
3. **`TravelGo_Bookings`**
   - Partition key: `booking_id` (`String`)
   - Global Secondary Index (GSI): **`UserBookingsIndex`**
     - Partition key: `user_email` (`String`)
     - Sort key: `created_at` (`String`)
     - Attribute projections: `All`

### 2. Create Amazon SNS Topic

1. Open **Amazon SNS** -> **Topics** -> **Create topic**.
2. Type: **Standard**, Name: `TravelGo-Booking-Alerts`.
3. Copy the Topic ARN (for example: `arn:aws:sns:us-east-1:123456789012:TravelGo-Booking-Alerts`).
4. **Important SNS behavior:** Email subscribers must click **Confirm subscription** in the AWS email before alerts are delivered. TravelGo automatically attaches a `FilterPolicy` (`{"recipient_email": ["<user-email>"]}`) during registration/dashboard subscription so alerts are never broadcast to other customers.

### 3. Create Least-Privilege IAM Policy & EC2 Role

1. Open **IAM** -> **Policies** -> **Create policy** -> **JSON**.
2. Paste the contents of [`iam-policy.json`](iam-policy.json) and replace `<REGION>` (e.g. `us-east-1`) and `<ACCOUNT_ID>` (your 12-digit AWS account ID).
3. Name the policy `TravelGo-App-Policy`.
4. Open **IAM** -> **Roles** -> **Create role**:
   - Trusted entity: **AWS service** -> **EC2**
   - Attach `TravelGo-App-Policy`
   - Name the role `TravelGo-EC2-Role`.

---

## Deploying to Amazon EC2

### 1. Launch EC2 Instance
- **AMI:** Amazon Linux 2023 (or Ubuntu 24.04 LTS)
- **Instance Type:** `t3.micro` (or `t2.micro`)
- **IAM Instance Profile:** Select `TravelGo-EC2-Role` (under Advanced details)
- **Security Group:**
  - SSH (`22/TCP`): **My IP**
  - Lab HTTP (`8000/TCP` or `5000/TCP`): **My IP** (restrict to your IP during student lab testing; use HTTPS via ALB/Nginx for production)

### 2. Connect & Install Application

```bash
ssh -i /path/to/your-key.pem ec2-user@<EC2_PUBLIC_IP>

sudo dnf update -y
sudo dnf install -y git python3 python3-pip
git clone https://github.com/<YOUR_GITHUB_USERNAME>/TravelGo.git
cd TravelGo

python3 -m venv venv
source venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

### 3. Configure Environment Variables (`/etc/travelgo.env`)

Flask and Gunicorn do **not** automatically read `.env.example`. Create `/etc/travelgo.env` with strict permissions:

```bash
SECRET_VAL=$(python3 -c "import secrets; print(secrets.token_hex(32))")
sudo tee /etc/travelgo.env > /dev/null <<EOF
SECRET_KEY=${SECRET_VAL}
FLASK_DEBUG=0
SESSION_COOKIE_SECURE=False
AWS_REGION=us-east-1
DDB_USERS_TABLE=TravelGo_Users
DDB_INVENTORY_TABLE=TravelGo_Inventory
DDB_BOOKINGS_TABLE=TravelGo_Bookings
SNS_TOPIC_ARN=arn:aws:sns:us-east-1:<YOUR_AWS_ACCOUNT_ID>:TravelGo-Booking-Alerts
EOF

sudo chmod 600 /etc/travelgo.env
sudo chown root:ec2-user /etc/travelgo.env
sudo chmod 640 /etc/travelgo.env
```

### 4. Seed Sample Inventory & Create Admin Account

Load `/etc/travelgo.env` in your current shell before running Flask CLI commands:

```bash
set -a
source /etc/travelgo.env
set +a

source venv/bin/activate
flask --app app init-data
flask --app app create-admin
```

### 5. Run with Gunicorn + systemd

Create `/etc/systemd/system/travelgo.service`:

```ini
[Unit]
Description=TravelGo Flask Gunicorn Service
After=network.target

[Service]
User=ec2-user
Group=ec2-user
WorkingDirectory=/home/ec2-user/TravelGo
EnvironmentFile=/etc/travelgo.env
ExecStart=/home/ec2-user/TravelGo/venv/bin/gunicorn --workers 2 --bind 0.0.0.0:8000 app:app
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

Start and verify:

```bash
sudo systemctl daemon-reload
sudo systemctl enable travelgo
sudo systemctl start travelgo
sudo systemctl status travelgo
curl -s http://127.0.0.1:8000/health
```

Visit `http://<EC2_PUBLIC_IP>:8000` in your browser.

### Updating After Git Changes

```bash
cd /home/ec2-user/TravelGo
git pull origin main
source venv/bin/activate
pip install -r requirements.txt
sudo systemctl restart travelgo
```

---

## Troubleshooting

- **`AccessDeniedException` in `/health` or logs:** Verify `TravelGo-EC2-Role` is attached to the EC2 instance and that `<REGION>` and `<ACCOUNT_ID>` in `TravelGo-App-Policy` match your DynamoDB tables and SNS topic.
- **`ResourceNotFoundException`:** Confirm all three DynamoDB table names (`TravelGo_Users`, `TravelGo_Inventory`, `TravelGo_Bookings`) and GSIs (`CategoryIndex`, `UserBookingsIndex`) exist in the same Region as `AWS_REGION`.
- **SNS emails not arriving:** Check your dashboard SNS status badge and spam folder. You must click **Confirm subscription** in the AWS Notification email first.
- **Session resets on EC2:** Ensure `SECRET_KEY` in `/etc/travelgo.env` is set to a fixed random hex string (not the placeholder) and restart `travelgo.service`.
