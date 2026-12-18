"""TravelGo — Unified Cloud Travel Booking Platform on AWS.

Single-file Flask application integrating:
- Amazon DynamoDB (Users, Inventory, Bookings with GSIs and atomic transactions)
- Amazon SNS (Email alerts with per-recipient FilterPolicy)
- AWS IAM (Instance profile credentials on EC2 via Boto3 default chain)
- Amazon EC2 (Served behind Gunicorn + systemd)
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from functools import wraps
import hmac
import json
import logging
import os
import re
import secrets
import uuid

import boto3
from boto3.dynamodb.conditions import Attr, Key
from boto3.dynamodb.types import TypeSerializer
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError
import click
from dotenv import load_dotenv
from flask import (
    Flask,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

# Load .env when running locally; on EC2 systemd loads /etc/travelgo.env.
load_dotenv()


def _env_bool(name: str, default: bool = False) -> bool:
    """Parse boolean environment variables safely."""
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


# ---------------------------------------------------------------------------
# Logging & Flask App Configuration
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("travelgo")

app = Flask(__name__)

_raw_secret = os.environ.get("SECRET_KEY", "").strip()
_secret_placeholder = "replace-with-a-long-random-secret-key"
if not _raw_secret or _raw_secret.startswith(_secret_placeholder):
    logger.warning(
        "SECRET_KEY is not configured; generating an ephemeral key for this process. "
        "Set a persistent SECRET_KEY in .env or /etc/travelgo.env for production."
    )
    _raw_secret = secrets.token_hex(32)
    SECRET_KEY_CONFIGURED = False
else:
    SECRET_KEY_CONFIGURED = True

app.config.update(
    SECRET_KEY=_raw_secret,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=_env_bool("SESSION_COOKIE_SECURE", False),
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
)

AWS_REGION = os.environ.get("AWS_REGION", "us-east-1").strip() or "us-east-1"
DDB_USERS_TABLE = os.environ.get("DDB_USERS_TABLE", "TravelGo_Users").strip()
DDB_INVENTORY_TABLE = os.environ.get("DDB_INVENTORY_TABLE", "TravelGo_Inventory").strip()
DDB_BOOKINGS_TABLE = os.environ.get("DDB_BOOKINGS_TABLE", "TravelGo_Bookings").strip()
SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN", "").strip()

VALID_CATEGORIES = ("flight", "train", "bus", "hotel")
CATEGORY_LABELS = {
    "flight": "Flight",
    "train": "Train",
    "bus": "Bus",
    "hotel": "Hotel",
}
EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
DATE_REGEX = re.compile(r"^\d{4}-\d{2}-\d{2}$")
TIME_REGEX = re.compile(r"^\d{2}:\d{2}$")

_serializer = TypeSerializer()
_dynamodb_resource = None
_dynamodb_client = None
_sns_client = None


# ---------------------------------------------------------------------------
# AWS SDK Helpers (Uses IAM Instance Profile on EC2 via Boto3 Default Chain)
# ---------------------------------------------------------------------------
def get_dynamodb_resource():
    """Return a cached Boto3 DynamoDB resource."""
    global _dynamodb_resource
    if _dynamodb_resource is None:
        _dynamodb_resource = boto3.resource("dynamodb", region_name=AWS_REGION)
    return _dynamodb_resource


def get_dynamodb_client():
    """Return a cached Boto3 DynamoDB low-level client for transactions."""
    global _dynamodb_client
    if _dynamodb_client is None:
        _dynamodb_client = boto3.client("dynamodb", region_name=AWS_REGION)
    return _dynamodb_client


def get_sns_client():
    """Return a cached Boto3 SNS client."""
    global _sns_client
    if _sns_client is None:
        _sns_client = boto3.client("sns", region_name=AWS_REGION)
    return _sns_client


def _serialize_item(item: dict) -> dict:
    """Serialize a Python dict into DynamoDB low-level AttributeValue format."""
    return {k: _serializer.serialize(v) for k, v in item.items()}


def _serialize_value(value) -> dict:
    """Serialize a single Python value into DynamoDB AttributeValue format."""
    return _serializer.serialize(value)


def _sns_configured() -> bool:
    """Check whether SNS_TOPIC_ARN looks like a real configured ARN."""
    return (
        bool(SNS_TOPIC_ARN)
        and SNS_TOPIC_ARN.startswith("arn:aws:sns:")
        and "<YOUR_AWS_ACCOUNT_ID>" not in SNS_TOPIC_ARN
    )


def _paginate_query(table, **kwargs) -> list[dict]:
    """Run a DynamoDB query across all pages using ExclusiveStartKey."""
    items: list[dict] = []
    response = table.query(**kwargs)
    items.extend(response.get("Items", []))
    while "LastEvaluatedKey" in response:
        kwargs["ExclusiveStartKey"] = response["LastEvaluatedKey"]
        response = table.query(**kwargs)
        items.extend(response.get("Items", []))
    return items


def _paginate_scan(table, max_items: int = 500, **kwargs) -> list[dict]:
    """Run a DynamoDB scan across pages up to max_items."""
    items: list[dict] = []
    response = table.scan(**kwargs)
    items.extend(response.get("Items", []))
    while "LastEvaluatedKey" in response and len(items) < max_items:
        kwargs["ExclusiveStartKey"] = response["LastEvaluatedKey"]
        response = table.scan(**kwargs)
        items.extend(response.get("Items", []))
    return items[:max_items]


def _utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _mask_email(email: str) -> str:
    """Mask email address for safe logging and admin summary display."""
    if "@" not in email:
        return "***"
    local, domain = email.split("@", 1)
    if len(local) <= 2:
        masked_local = local[0] + "*"
    else:
        masked_local = local[:2] + "***"
    return f"{masked_local}@{domain}"


# ---------------------------------------------------------------------------
# Security: CSRF Protection & Auth Decorators
# ---------------------------------------------------------------------------
def generate_csrf_token() -> str:
    """Get or create a per-session CSRF token."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


@app.context_processor
def inject_template_globals():
    """Expose safe helper values to all Jinja2 templates."""
    return {
        "csrf_token": generate_csrf_token,
        "category_labels": CATEGORY_LABELS,
        "current_user_email": session.get("user_email"),
        "current_user_name": session.get("user_name"),
        "current_user_role": session.get("user_role"),
        "sns_configured": _sns_configured(),
        "aws_region": AWS_REGION,
    }


@app.before_request
def verify_csrf_on_post():
    """Validate CSRF token on every state-changing POST request."""
    if request.method == "POST":
        expected = session.get("_csrf_token")
        submitted = request.form.get("csrf_token", "")
        if not expected or not submitted or not hmac.compare_digest(expected, submitted):
            logger.warning("CSRF validation failed for path=%s", request.path)
            abort(400, description="Invalid or missing CSRF token. Please refresh and try again.")


def login_required(view):
    """Require an authenticated user session."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_email"):
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    """Require an authenticated admin user."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_email"):
            flash("Please log in with an administrator account.", "warning")
            return redirect(url_for("login", next=request.path))
        if session.get("user_role") != "admin":
            flash("Administrator access is required for that page.", "error")
            return redirect(url_for("dashboard"))
        return view(*args, **kwargs)

    return wrapped


# ---------------------------------------------------------------------------
# SNS Email Alert Helpers
# ---------------------------------------------------------------------------
def subscribe_user_email(email: str) -> tuple[str, str]:
    """Subscribe a user's email to SNS with a recipient_email FilterPolicy.

    Using FilterPolicy prevents fan-out leaks where one traveller's booking
    confirmation could be sent to other subscribed travellers.
    Returns (status_code, human_message).
    """
    if not _sns_configured():
        return (
            "SNS_NOT_CONFIGURED",
            "SNS_TOPIC_ARN is not configured yet. Alerts are disabled until configured.",
        )
    try:
        sns = get_sns_client()
        filter_policy = json.dumps({"recipient_email": [email]})
        resp = sns.subscribe(
            TopicArn=SNS_TOPIC_ARN,
            Protocol="email",
            Endpoint=email,
            Attributes={"FilterPolicy": filter_policy},
            ReturnSubscriptionArn=True,
        )
        sub_arn = resp.get("SubscriptionArn", "pending confirmation")
        if sub_arn and sub_arn.lower() != "pending confirmation" and sub_arn.startswith("arn:"):
            return ("CONFIRMED", "Your email is already confirmed for SNS alerts.")
        return (
            "PENDING_CONFIRMATION",
            "SNS subscription requested. Please check your inbox and click "
            "'Confirm subscription' in the AWS Notification email to receive alerts.",
        )
    except (ClientError, BotoCoreError, NoCredentialsError) as exc:
        logger.error("SNS subscribe failed for %s: %s", _mask_email(email), exc)
        return (
            "SNS_ERROR",
            "Could not register SNS email subscription due to an AWS permissions or service error.",
        )


def check_email_subscription_status(email: str) -> str:
    """Inspect SNS topic subscriptions (paginated) to report current email status."""
    if not _sns_configured():
        return "NOT_CONFIGURED"
    try:
        sns = get_sns_client()
        kwargs = {"TopicArn": SNS_TOPIC_ARN}
        while True:
            resp = sns.list_subscriptions_by_topic(**kwargs)
            for sub in resp.get("Subscriptions", []):
                if (
                    sub.get("Protocol") == "email"
                    and sub.get("Endpoint", "").strip().lower() == email
                ):
                    arn = sub.get("SubscriptionArn", "")
                    if arn == "PendingConfirmation":
                        return "PENDING_CONFIRMATION"
                    if arn.startswith("arn:aws:sns:"):
                        return "CONFIRMED"
            next_token = resp.get("NextToken")
            if not next_token:
                break
            kwargs["NextToken"] = next_token
        return "UNSUBSCRIBED"
    except (ClientError, BotoCoreError, NoCredentialsError) as exc:
        logger.warning("Unable to inspect SNS subscriptions: %s", exc)
        return "UNKNOWN"


def publish_booking_alert(user_email: str, booking: dict, event_type: str) -> tuple[str, str]:
    """Publish a booking confirmation or cancellation alert to Amazon SNS.

    Publishes only non-sensitive booking summary fields and uses
    MessageAttributes['recipient_email'] so SNS FilterPolicy targets only
    the matching subscriber.
    """
    if not _sns_configured():
        return ("SNS_NOT_CONFIGURED", "SNS topic ARN not configured")

    status_word = "CONFIRMED" if event_type == "BOOKING_CONFIRMED" else "CANCELLED"
    subject = f"TravelGo Booking {status_word}: {booking['booking_id']}"
    message_lines = [
        f"TravelGo Notification: Your booking is {status_word}.",
        "",
        f"Booking Reference : {booking['booking_id']}",
        f"Travel Mode       : {CATEGORY_LABELS.get(booking['category'], booking['category'])}",
        f"Service           : {booking['title']} ({booking['provider']})",
        f"Route / Location  : {booking['origin']} -> {booking['destination']}",
        f"Travel Date       : {booking['travel_date']}",
        f"Seats / Rooms     : {booking['quantity']}",
        f"Total Amount (USD): ${booking['total_price']}",
        f"Status            : {booking['status']}",
        f"Updated At (UTC)  : {booking['updated_at']}",
        "",
        "Note: Email delivery requires a confirmed AWS SNS subscription for your email address.",
    ]

    try:
        sns = get_sns_client()
        resp = sns.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject=subject[:100],
            Message="\n".join(message_lines),
            MessageAttributes={
                "recipient_email": {
                    "DataType": "String",
                    "StringValue": user_email,
                },
                "event_type": {
                    "DataType": "String",
                    "StringValue": event_type,
                },
            },
        )
        message_id = resp.get("MessageId", "unknown")
        logger.info(
            "Published SNS %s alert for booking=%s message_id=%s",
            event_type,
            booking["booking_id"],
            message_id,
        )
        return ("QUEUED_TO_SNS", message_id)
    except (ClientError, BotoCoreError, NoCredentialsError) as exc:
        logger.error(
            "SNS publish failed for booking=%s: %s",
            booking["booking_id"],
            exc,
        )
        return ("SNS_FAILED", "SNS publish error")


# ---------------------------------------------------------------------------
# Sample Data Seeding (Synthetic Non-PII Data)
# ---------------------------------------------------------------------------
def build_sample_inventory() -> list[dict]:
    """Generate synthetic sample listings across flights, trains, buses, and hotels."""
    now = _utc_now_iso()
    base_date = datetime.now(timezone.utc).date()

    def future_date(days: int) -> str:
        return (base_date + timedelta(days=days)).strftime("%Y-%m-%d")

    return [
        {
            "item_id": "FLT-101",
            "category": "flight",
            "provider": "SkyLink Air",
            "title": "SkyLink Express SL-204",
            "origin": "New York (JFK)",
            "destination": "Chicago (ORD)",
            "departure_date": future_date(7),
            "departure_time": "08:30",
            "price_usd": Decimal("189.00"),
            "total_seats": 45,
            "available_seats": 45,
            "active": True,
            "created_at": now,
        },
        {
            "item_id": "FLT-102",
            "category": "flight",
            "provider": "AeroJet Regional",
            "title": "AeroJet Coastal AJ-512",
            "origin": "San Francisco (SFO)",
            "destination": "Seattle (SEA)",
            "departure_date": future_date(10),
            "departure_time": "14:15",
            "price_usd": Decimal("145.50"),
            "total_seats": 32,
            "available_seats": 32,
            "active": True,
            "created_at": now,
        },
        {
            "item_id": "FLT-103",
            "category": "flight",
            "provider": "CloudWing Airlines",
            "title": "CloudWing Direct CW-880",
            "origin": "Boston (BOS)",
            "destination": "Miami (MIA)",
            "departure_date": future_date(14),
            "departure_time": "10:45",
            "price_usd": Decimal("210.00"),
            "total_seats": 60,
            "available_seats": 60,
            "active": True,
            "created_at": now,
        },
        {
            "item_id": "TRN-201",
            "category": "train",
            "provider": "MetroRail Express",
            "title": "Northeast Corridor FastTrain 401",
            "origin": "New York (Penn)",
            "destination": "Washington DC (Union)",
            "departure_date": future_date(5),
            "departure_time": "09:00",
            "price_usd": Decimal("78.00"),
            "total_seats": 80,
            "available_seats": 80,
            "active": True,
            "created_at": now,
        },
        {
            "item_id": "TRN-202",
            "category": "train",
            "provider": "Pacific Coast Rail",
            "title": "Coastline Scenic Express 118",
            "origin": "Los Angeles (Union)",
            "destination": "San Diego (Santa Fe)",
            "departure_date": future_date(8),
            "departure_time": "11:20",
            "price_usd": Decimal("42.00"),
            "total_seats": 90,
            "available_seats": 90,
            "active": True,
            "created_at": now,
        },
        {
            "item_id": "TRN-203",
            "category": "train",
            "provider": "Midwest Rail",
            "title": "Great Lakes Link 209",
            "origin": "Chicago (Union)",
            "destination": "Detroit (Central)",
            "departure_date": future_date(12),
            "departure_time": "16:00",
            "price_usd": Decimal("54.00"),
            "total_seats": 70,
            "available_seats": 70,
            "active": True,
            "created_at": now,
        },
        {
            "item_id": "BUS-301",
            "category": "bus",
            "provider": "GreenCoach Lines",
            "title": "GreenCoach Nonstop GC-12",
            "origin": "Boston (South Station)",
            "destination": "New York (Midtown)",
            "departure_date": future_date(4),
            "departure_time": "07:45",
            "price_usd": Decimal("29.00"),
            "total_seats": 40,
            "available_seats": 40,
            "active": True,
            "created_at": now,
        },
        {
            "item_id": "BUS-302",
            "category": "bus",
            "provider": "SunBelt Shuttle",
            "title": "Texas Triangle Coach SB-55",
            "origin": "Austin (Downtown)",
            "destination": "Dallas (West End)",
            "departure_date": future_date(6),
            "departure_time": "13:30",
            "price_usd": Decimal("24.50"),
            "total_seats": 36,
            "available_seats": 36,
            "active": True,
            "created_at": now,
        },
        {
            "item_id": "BUS-303",
            "category": "bus",
            "provider": "Cascade Motorways",
            "title": "Emerald Route Coach CM-90",
            "origin": "Portland (Union)",
            "destination": "Seattle (King St)",
            "departure_date": future_date(9),
            "departure_time": "15:10",
            "price_usd": Decimal("27.00"),
            "total_seats": 44,
            "available_seats": 44,
            "active": True,
            "created_at": now,
        },
        {
            "item_id": "HTL-401",
            "category": "hotel",
            "provider": "HarborView Hospitality",
            "title": "HarborView Downtown Suites (Per Night)",
            "origin": "Chicago",
            "destination": "Chicago (Loop District)",
            "departure_date": future_date(7),
            "departure_time": "15:00",
            "price_usd": Decimal("135.00"),
            "total_seats": 25,
            "available_seats": 25,
            "active": True,
            "created_at": now,
        },
        {
            "item_id": "HTL-402",
            "category": "hotel",
            "provider": "Evergreen Stays",
            "title": "Evergreen Waterfront Inn (Per Night)",
            "origin": "Seattle",
            "destination": "Seattle (Belltown)",
            "departure_date": future_date(10),
            "departure_time": "15:00",
            "price_usd": Decimal("119.00"),
            "total_seats": 30,
            "available_seats": 30,
            "active": True,
            "created_at": now,
        },
        {
            "item_id": "HTL-403",
            "category": "hotel",
            "provider": "Capital Plaza Hotels",
            "title": "Capital Plaza Central (Per Night)",
            "origin": "Washington DC",
            "destination": "Washington DC (Metro Center)",
            "departure_date": future_date(5),
            "departure_time": "14:00",
            "price_usd": Decimal("149.00"),
            "total_seats": 20,
            "available_seats": 20,
            "active": True,
            "created_at": now,
        },
    ]


def seed_sample_inventory() -> tuple[int, int]:
    """Insert synthetic sample inventory into DynamoDB without overwriting existing items."""
    table = get_dynamodb_resource().Table(DDB_INVENTORY_TABLE)
    inserted = 0
    skipped = 0
    for item in build_sample_inventory():
        try:
            table.put_item(
                Item=item,
                ConditionExpression="attribute_not_exists(item_id)",
            )
            inserted += 1
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ConditionalCheckFailedException":
                skipped += 1
            else:
                raise
    return inserted, skipped


# ---------------------------------------------------------------------------
# Data Query Helpers
# ---------------------------------------------------------------------------
def search_inventory(
    category: str = "all",
    origin: str = "",
    destination: str = "",
    travel_date: str = "",
    max_price: str = "",
    include_inactive: bool = False,
) -> tuple[list[dict], str | None]:
    """Query or scan TravelGo_Inventory with pagination and filter criteria."""
    try:
        table = get_dynamodb_resource().Table(DDB_INVENTORY_TABLE)
        if category in VALID_CATEGORIES:
            if travel_date and DATE_REGEX.match(travel_date):
                key_expr = Key("category").eq(category) & Key("departure_date").eq(travel_date)
            else:
                key_expr = Key("category").eq(category)
            query_kwargs = {
                "IndexName": "CategoryIndex",
                "KeyConditionExpression": key_expr,
            }
            if not include_inactive:
                query_kwargs["FilterExpression"] = Attr("active").eq(True)
            items = _paginate_query(table, **query_kwargs)
        else:
            scan_kwargs = {}
            if not include_inactive:
                scan_kwargs["FilterExpression"] = Attr("active").eq(True)
            items = _paginate_scan(table, **scan_kwargs)

        origin_q = origin.strip().lower()
        dest_q = destination.strip().lower()
        date_q = travel_date.strip()
        max_price_val = None
        if max_price.strip():
            try:
                max_price_val = Decimal(max_price.strip())
            except InvalidOperation:
                return [], "Maximum price must be a valid number."

        filtered: list[dict] = []
        for item in items:
            if origin_q and origin_q not in item.get("origin", "").lower() and origin_q not in item.get("title", "").lower():
                continue
            if dest_q and dest_q not in item.get("destination", "").lower() and dest_q not in item.get("title", "").lower():
                continue
            if date_q and item.get("departure_date", "") != date_q:
                continue
            if max_price_val is not None and Decimal(str(item.get("price_usd", 0))) > max_price_val:
                continue
            filtered.append(item)

        filtered.sort(key=lambda x: (x.get("departure_date", ""), x.get("departure_time", ""), x.get("item_id", "")))
        return filtered, None
    except (ClientError, BotoCoreError, NoCredentialsError) as exc:
        logger.error("Failed to query inventory: %s", exc)
        return [], "Unable to reach DynamoDB inventory table. Check AWS IAM permissions and table configuration."


# ---------------------------------------------------------------------------
# Web Routes
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    """Landing page with unified multi-modal search and featured listings."""
    featured, db_error = search_inventory(category="all")
    if db_error:
        flash(db_error, "warning")
    return render_template("index.html", featured=featured[:6])


@app.route("/search")
def search():
    """Unified search page for buses, trains, flights, and hotels."""
    category = request.args.get("category", "all").strip().lower()
    if category not in (*VALID_CATEGORIES, "all"):
        category = "all"
    origin = request.args.get("origin", "").strip()
    destination = request.args.get("destination", "").strip()
    travel_date = request.args.get("travel_date", "").strip()
    max_price = request.args.get("max_price", "").strip()

    if travel_date and not DATE_REGEX.match(travel_date):
        flash("Travel date must be formatted as YYYY-MM-DD.", "error")
        travel_date = ""

    results, err = search_inventory(
        category=category,
        origin=origin,
        destination=destination,
        travel_date=travel_date,
        max_price=max_price,
    )
    if err:
        flash(err, "error")

    return render_template(
        "search.html",
        results=results,
        filters={
            "category": category,
            "origin": origin,
            "destination": destination,
            "travel_date": travel_date,
            "max_price": max_price,
        },
    )


@app.route("/register", methods=["GET", "POST"])
def register():
    """Register a new traveller account with conditional DynamoDB write."""
    if session.get("user_email"):
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")
        subscribe_alerts = request.form.get("subscribe_alerts") == "on"

        errors: list[str] = []
        if len(full_name) < 2 or len(full_name) > 80:
            errors.append("Full name must be between 2 and 80 characters.")
        if not EMAIL_REGEX.match(email):
            errors.append("Please enter a valid email address.")
        if len(password) < 8:
            errors.append("Password must be at least 8 characters long.")
        if password != confirm_password:
            errors.append("Passwords do not match.")

        if errors:
            for err in errors:
                flash(err, "error")
            return render_template("register.html", form_data={"full_name": full_name, "email": email})

        sns_status = "UNSUBSCRIBED"
        sns_message = ""
        if subscribe_alerts:
            sns_status, sns_message = subscribe_user_email(email)

        user_item = {
            "email": email,
            "user_id": str(uuid.uuid4()),
            "full_name": full_name,
            "password_hash": generate_password_hash(password),
            "role": "traveller",
            "sns_status": sns_status,
            "created_at": _utc_now_iso(),
        }

        try:
            users_table = get_dynamodb_resource().Table(DDB_USERS_TABLE)
            users_table.put_item(
                Item=user_item,
                ConditionExpression="attribute_not_exists(email)",
            )
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ConditionalCheckFailedException":
                flash("An account with that email already exists. Please log in.", "error")
            else:
                logger.error("DynamoDB registration failed: %s", exc)
                flash("Registration failed due to an AWS DynamoDB error. Check table and IAM setup.", "error")
            return render_template("register.html", form_data={"full_name": full_name, "email": email})
        except (BotoCoreError, NoCredentialsError) as exc:
            logger.error("AWS credentials/connection error during registration: %s", exc)
            flash("Unable to reach AWS DynamoDB. Verify IAM instance profile or credentials.", "error")
            return render_template("register.html", form_data={"full_name": full_name, "email": email})

        flash("Account created successfully! You can now log in.", "success")
        if sns_message:
            flash(sns_message, "info")
        return redirect(url_for("login"))

    return render_template("register.html", form_data={})


@app.route("/login", methods=["GET", "POST"])
def login():
    """Authenticate a traveller or admin against TravelGo_Users."""
    if session.get("user_email"):
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not EMAIL_REGEX.match(email) or not password:
            flash("Please provide a valid email and password.", "error")
            return render_template("login.html", email=email)

        try:
            users_table = get_dynamodb_resource().Table(DDB_USERS_TABLE)
            resp = users_table.get_item(Key={"email": email})
            user = resp.get("Item")
        except (ClientError, BotoCoreError, NoCredentialsError) as exc:
            logger.error("DynamoDB login lookup failed: %s", exc)
            flash("Unable to authenticate against AWS DynamoDB right now.", "error")
            return render_template("login.html", email=email)

        if not user or not check_password_hash(user.get("password_hash", ""), password):
            flash("Invalid email or password.", "error")
            return render_template("login.html", email=email)

        # Rotate session contents and CSRF token on successful login
        session.clear()
        session.permanent = True
        session["user_email"] = user["email"]
        session["user_name"] = user["full_name"]
        session["user_role"] = user.get("role", "traveller")
        session["_csrf_token"] = secrets.token_urlsafe(32)

        flash(f"Welcome back, {user['full_name']}!", "success")
        next_url = request.args.get("next", "")
        if next_url.startswith("/") and not next_url.startswith("//"):
            return redirect(next_url)
        if session["user_role"] == "admin":
            return redirect(url_for("admin_panel"))
        return redirect(url_for("dashboard"))

    return render_template("login.html", email="")


@app.route("/logout", methods=["POST"])
def logout():
    """Sign out the current user."""
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("index"))


@app.route("/dashboard")
@login_required
def dashboard():
    """Display the authenticated user's bookings and SNS alert status."""
    user_email = session["user_email"]
    bookings: list[dict] = []
    try:
        bookings_table = get_dynamodb_resource().Table(DDB_BOOKINGS_TABLE)
        bookings = _paginate_query(
            bookings_table,
            IndexName="UserBookingsIndex",
            KeyConditionExpression=Key("user_email").eq(user_email),
            ScanIndexForward=False,
        )
    except (ClientError, BotoCoreError, NoCredentialsError) as exc:
        logger.error("Failed to fetch bookings for %s: %s", _mask_email(user_email), exc)
        flash("Unable to load your bookings from DynamoDB.", "error")

    sns_status = check_email_subscription_status(user_email)
    confirmed_count = sum(1 for b in bookings if b.get("status") == "CONFIRMED")
    cancelled_count = sum(1 for b in bookings if b.get("status") == "CANCELLED")

    return render_template(
        "dashboard.html",
        bookings=bookings,
        sns_status=sns_status,
        confirmed_count=confirmed_count,
        cancelled_count=cancelled_count,
    )


@app.route("/alerts/subscribe", methods=["POST"])
@login_required
def subscribe_alerts():
    """Subscribe or re-request SNS email confirmation for the logged-in user."""
    user_email = session["user_email"]
    sns_status, msg = subscribe_user_email(user_email)
    try:
        users_table = get_dynamodb_resource().Table(DDB_USERS_TABLE)
        users_table.update_item(
            Key={"email": user_email},
            UpdateExpression="SET sns_status = :st",
            ExpressionAttributeValues={":st": sns_status},
        )
    except (ClientError, BotoCoreError, NoCredentialsError) as exc:
        logger.warning("Could not update user sns_status in DynamoDB: %s", exc)

    flash(msg, "info" if sns_status in {"PENDING_CONFIRMATION", "CONFIRMED"} else "warning")
    return redirect(url_for("dashboard"))


@app.route("/book/<item_id>", methods=["POST"])
@login_required
def book_item(item_id: str):
    """Create a booking atomically using DynamoDB transact_write_items and send SNS alert."""
    raw_qty = request.form.get("quantity", "1").strip()
    try:
        quantity = int(raw_qty)
    except ValueError:
        flash("Quantity must be a whole number.", "error")
        return redirect(url_for("search"))

    if quantity < 1 or quantity > 10:
        flash("You can book between 1 and 10 seats/rooms per reservation.", "error")
        return redirect(url_for("search"))

    inv_table = get_dynamodb_resource().Table(DDB_INVENTORY_TABLE)
    try:
        resp = inv_table.get_item(Key={"item_id": item_id})
        item = resp.get("Item")
    except (ClientError, BotoCoreError, NoCredentialsError) as exc:
        logger.error("Failed to load inventory item %s: %s", item_id, exc)
        flash("Unable to verify travel inventory in DynamoDB.", "error")
        return redirect(url_for("search"))

    if not item or not item.get("active", False):
        flash("That travel listing is unavailable.", "error")
        return redirect(url_for("search"))

    unit_price = Decimal(str(item["price_usd"]))
    total_price = (unit_price * quantity).quantize(Decimal("0.01"))
    now = _utc_now_iso()
    booking_id = f"BK-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{secrets.token_hex(3).upper()}"

    booking_record = {
        "booking_id": booking_id,
        "user_email": session["user_email"],
        "user_name": session["user_name"],
        "item_id": item["item_id"],
        "category": item["category"],
        "title": item["title"],
        "provider": item["provider"],
        "origin": item["origin"],
        "destination": item["destination"],
        "travel_date": item["departure_date"],
        "quantity": quantity,
        "unit_price": unit_price,
        "total_price": total_price,
        "status": "CONFIRMED",
        "notification_status": "PENDING",
        "notification_message_id": "",
        "created_at": now,
        "updated_at": now,
    }

    ddb_client = get_dynamodb_client()
    try:
        ddb_client.transact_write_items(
            TransactItems=[
                {
                    "Update": {
                        "TableName": DDB_INVENTORY_TABLE,
                        "Key": {"item_id": _serialize_value(item_id)},
                        "UpdateExpression": "SET available_seats = available_seats - :qty",
                        "ConditionExpression": "available_seats >= :qty AND active = :active_true",
                        "ExpressionAttributeValues": {
                            ":qty": _serialize_value(quantity),
                            ":active_true": _serialize_value(True),
                        },
                    }
                },
                {
                    "Put": {
                        "TableName": DDB_BOOKINGS_TABLE,
                        "Item": _serialize_item(booking_record),
                        "ConditionExpression": "attribute_not_exists(booking_id)",
                    }
                },
            ]
        )
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "TransactionCanceledException":
            flash("Not enough seats/rooms remain for this listing, or it is no longer active.", "error")
        else:
            logger.error("Booking transaction failed for item=%s: %s", item_id, exc)
            flash("Could not complete booking due to a DynamoDB error.", "error")
        return redirect(url_for("search"))
    except (BotoCoreError, NoCredentialsError) as exc:
        logger.error("AWS error during booking transaction: %s", exc)
        flash("Unable to complete booking. Check AWS connectivity and IAM permissions.", "error")
        return redirect(url_for("search"))

    # Publish confirmation alert via SNS without failing the already-committed booking
    notif_status, msg_id_or_note = publish_booking_alert(
        session["user_email"], booking_record, "BOOKING_CONFIRMED"
    )
    try:
        bookings_table = get_dynamodb_resource().Table(DDB_BOOKINGS_TABLE)
        bookings_table.update_item(
            Key={"booking_id": booking_id},
            UpdateExpression="SET notification_status = :ns, notification_message_id = :mid",
            ExpressionAttributeValues={
                ":ns": notif_status,
                ":mid": msg_id_or_note,
            },
        )
    except (ClientError, BotoCoreError, NoCredentialsError) as exc:
        logger.warning("Failed to update notification_status on booking=%s: %s", booking_id, exc)

    if notif_status == "QUEUED_TO_SNS":
        flash(
            f"Booking {booking_id} confirmed! Alert queued via AWS SNS (MessageId: {msg_id_or_note}). "
            "Delivery occurs if your email subscription is confirmed.",
            "success",
        )
    else:
        flash(
            f"Booking {booking_id} confirmed and stored in DynamoDB! "
            f"(SNS notification status: {notif_status}).",
            "warning",
        )
    return redirect(url_for("dashboard"))


@app.route("/cancel/<booking_id>", methods=["POST"])
@login_required
def cancel_booking(booking_id: str):
    """Cancel an owned booking atomically and restore seats in TravelGo_Inventory."""
    user_email = session["user_email"]
    bookings_table = get_dynamodb_resource().Table(DDB_BOOKINGS_TABLE)
    try:
        resp = bookings_table.get_item(Key={"booking_id": booking_id})
        booking = resp.get("Item")
    except (ClientError, BotoCoreError, NoCredentialsError) as exc:
        logger.error("Failed to fetch booking=%s for cancellation: %s", booking_id, exc)
        flash("Unable to load booking record from DynamoDB.", "error")
        return redirect(url_for("dashboard"))

    if not booking:
        flash("Booking not found.", "error")
        return redirect(url_for("dashboard"))

    # Server-side ownership authorization check
    if booking.get("user_email") != user_email and session.get("user_role") != "admin":
        logger.warning(
            "Unauthorized cancel attempt on booking=%s by %s",
            booking_id,
            _mask_email(user_email),
        )
        abort(403, description="You do not have permission to cancel this booking.")

    if booking.get("status") != "CONFIRMED":
        flash(f"Booking {booking_id} is already {booking.get('status')}.", "info")
        return redirect(url_for("dashboard"))

    now = _utc_now_iso()
    qty = int(booking["quantity"])
    owner_email = booking["user_email"]
    ddb_client = get_dynamodb_client()
    try:
        ddb_client.transact_write_items(
            TransactItems=[
                {
                    "Update": {
                        "TableName": DDB_BOOKINGS_TABLE,
                        "Key": {"booking_id": _serialize_value(booking_id)},
                        "UpdateExpression": "SET #st = :cancelled, updated_at = :now",
                        "ConditionExpression": "user_email = :owner AND #st = :confirmed",
                        "ExpressionAttributeNames": {"#st": "status"},
                        "ExpressionAttributeValues": {
                            ":cancelled": _serialize_value("CANCELLED"),
                            ":confirmed": _serialize_value("CONFIRMED"),
                            ":owner": _serialize_value(owner_email),
                            ":now": _serialize_value(now),
                        },
                    }
                },
                {
                    "Update": {
                        "TableName": DDB_INVENTORY_TABLE,
                        "Key": {"item_id": _serialize_value(booking["item_id"])},
                        "UpdateExpression": "SET available_seats = available_seats + :qty",
                        "ConditionExpression": "attribute_exists(item_id)",
                        "ExpressionAttributeValues": {
                            ":qty": _serialize_value(qty),
                        },
                    }
                },
            ]
        )
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "TransactionCanceledException":
            flash("Booking could not be cancelled (it may already be cancelled).", "warning")
        else:
            logger.error("Cancel transaction failed for booking=%s: %s", booking_id, exc)
            flash("Cancellation failed due to an AWS DynamoDB error.", "error")
        return redirect(url_for("dashboard"))
    except (BotoCoreError, NoCredentialsError) as exc:
        logger.error("AWS error during cancellation: %s", exc)
        flash("Unable to cancel booking right now.", "error")
        return redirect(url_for("dashboard"))

    booking["status"] = "CANCELLED"
    booking["updated_at"] = now
    notif_status, msg_id_or_note = publish_booking_alert(
        owner_email, booking, "BOOKING_CANCELLED"
    )
    try:
        bookings_table.update_item(
            Key={"booking_id": booking_id},
            UpdateExpression="SET notification_status = :ns, notification_message_id = :mid",
            ExpressionAttributeValues={
                ":ns": notif_status,
                ":mid": msg_id_or_note,
            },
        )
    except (ClientError, BotoCoreError, NoCredentialsError) as exc:
        logger.warning("Failed to update cancellation notification status: %s", exc)

    if notif_status == "QUEUED_TO_SNS":
        flash(
            f"Booking {booking_id} cancelled and {qty} seat(s)/room(s) restored. "
            f"SNS cancellation alert queued (MessageId: {msg_id_or_note}).",
            "info",
        )
    else:
        flash(
            f"Booking {booking_id} cancelled and seats restored. "
            f"(SNS notification status: {notif_status}).",
            "warning",
        )
    return redirect(url_for("dashboard"))


@app.route("/admin", methods=["GET", "POST"])
@admin_required
def admin_panel():
    """Administrator dashboard to add listings, toggle availability, and inspect bookings."""
    if request.method == "POST":
        category = request.form.get("category", "").strip().lower()
        provider = request.form.get("provider", "").strip()
        title = request.form.get("title", "").strip()
        origin = request.form.get("origin", "").strip()
        destination = request.form.get("destination", "").strip()
        departure_date = request.form.get("departure_date", "").strip()
        departure_time = request.form.get("departure_time", "").strip()
        raw_price = request.form.get("price_usd", "").strip()
        raw_seats = request.form.get("total_seats", "").strip()

        errors: list[str] = []
        if category not in VALID_CATEGORIES:
            errors.append("Invalid travel category.")
        if not provider or not title or not origin or not destination:
            errors.append("Provider, title, origin, and destination are required.")
        if not DATE_REGEX.match(departure_date):
            errors.append("Departure date must be YYYY-MM-DD.")
        if not TIME_REGEX.match(departure_time):
            errors.append("Departure time must be HH:MM.")

        price_val = Decimal("0")
        try:
            price_val = Decimal(raw_price).quantize(Decimal("0.01"))
            if price_val <= 0:
                errors.append("Price must be greater than zero.")
        except InvalidOperation:
            errors.append("Price must be a valid decimal amount.")

        seats_val = 0
        try:
            seats_val = int(raw_seats)
            if seats_val < 1 or seats_val > 1000:
                errors.append("Total seats/rooms must be between 1 and 1000.")
        except ValueError:
            errors.append("Total seats/rooms must be a whole number.")

        if errors:
            for err in errors:
                flash(err, "error")
        else:
            prefix = {"flight": "FLT", "train": "TRN", "bus": "BUS", "hotel": "HTL"}[category]
            item_id = f"{prefix}-{secrets.token_hex(3).upper()}"
            new_item = {
                "item_id": item_id,
                "category": category,
                "provider": provider,
                "title": title,
                "origin": origin,
                "destination": destination,
                "departure_date": departure_date,
                "departure_time": departure_time,
                "price_usd": price_val,
                "total_seats": seats_val,
                "available_seats": seats_val,
                "active": True,
                "created_at": _utc_now_iso(),
            }
            try:
                inv_table = get_dynamodb_resource().Table(DDB_INVENTORY_TABLE)
                inv_table.put_item(
                    Item=new_item,
                    ConditionExpression="attribute_not_exists(item_id)",
                )
                flash(f"Added listing {item_id} ({title}) to DynamoDB.", "success")
                return redirect(url_for("admin_panel"))
            except (ClientError, BotoCoreError, NoCredentialsError) as exc:
                logger.error("Failed to create inventory listing: %s", exc)
                flash("Could not save new listing to DynamoDB.", "error")

    inventory, inv_err = search_inventory(category="all", include_inactive=True)
    if inv_err:
        flash(inv_err, "error")

    recent_bookings: list[dict] = []
    try:
        bookings_table = get_dynamodb_resource().Table(DDB_BOOKINGS_TABLE)
        recent_bookings = _paginate_scan(bookings_table, max_items=50)
        recent_bookings.sort(key=lambda b: b.get("created_at", ""), reverse=True)
        for b in recent_bookings:
            b["masked_email"] = _mask_email(b.get("user_email", ""))
    except (ClientError, BotoCoreError, NoCredentialsError) as exc:
        logger.warning("Admin failed to scan bookings: %s", exc)

    return render_template(
        "admin.html",
        inventory=inventory,
        recent_bookings=recent_bookings[:25],
    )


@app.route("/admin/toggle/<item_id>", methods=["POST"])
@admin_required
def admin_toggle_item(item_id: str):
    """Enable or disable a travel inventory listing."""
    inv_table = get_dynamodb_resource().Table(DDB_INVENTORY_TABLE)
    try:
        resp = inv_table.get_item(Key={"item_id": item_id})
        item = resp.get("Item")
        if not item:
            flash("Listing not found.", "error")
            return redirect(url_for("admin_panel"))
        new_state = not bool(item.get("active", True))
        inv_table.update_item(
            Key={"item_id": item_id},
            UpdateExpression="SET active = :val",
            ExpressionAttributeValues={":val": new_state},
        )
        flash(
            f"Listing {item_id} is now {'ACTIVE' if new_state else 'INACTIVE'}.",
            "info",
        )
    except (ClientError, BotoCoreError, NoCredentialsError) as exc:
        logger.error("Failed to toggle listing %s: %s", item_id, exc)
        flash("Unable to update listing status.", "error")
    return redirect(url_for("admin_panel"))


@app.route("/admin/seed", methods=["POST"])
@admin_required
def admin_seed_data():
    """Seed synthetic travel inventory from the admin panel."""
    try:
        inserted, skipped = seed_sample_inventory()
        flash(
            f"Sample inventory sync complete: {inserted} added, {skipped} already existed.",
            "success",
        )
    except (ClientError, BotoCoreError, NoCredentialsError) as exc:
        logger.error("Admin seed failed: %s", exc)
        flash("Failed to seed DynamoDB inventory. Check IAM permissions and table names.", "error")
    return redirect(url_for("admin_panel"))


@app.route("/health")
def health():
    """Health check endpoint verifying DynamoDB table reachability without exposing secrets."""
    table_status = {}
    all_ok = True
    client = get_dynamodb_client()
    for table_name in (DDB_USERS_TABLE, DDB_INVENTORY_TABLE, DDB_BOOKINGS_TABLE):
        try:
            resp = client.describe_table(TableName=table_name)
            table_status[table_name] = resp["Table"]["TableStatus"]
        except (ClientError, BotoCoreError, NoCredentialsError) as exc:
            all_ok = False
            code = exc.response["Error"]["Code"] if isinstance(exc, ClientError) else type(exc).__name__
            table_status[table_name] = f"ERROR:{code}"

    payload = {
        "status": "ok" if all_ok else "degraded",
        "region": AWS_REGION,
        "secret_key_configured": SECRET_KEY_CONFIGURED,
        "sns_configured": _sns_configured(),
        "dynamodb_tables": table_status,
    }
    return jsonify(payload), 200 if all_ok else 503


# ---------------------------------------------------------------------------
# Error Handlers
# ---------------------------------------------------------------------------
@app.errorhandler(400)
def bad_request(err):
    flash(str(err.description), "error")
    return redirect(request.referrer or url_for("index"))


@app.errorhandler(403)
def forbidden(err):
    flash(str(err.description), "error")
    return redirect(url_for("dashboard"))


@app.errorhandler(404)
def not_found(_err):
    flash("The requested page was not found.", "warning")
    return redirect(url_for("index"))


# ---------------------------------------------------------------------------
# Flask CLI Commands for Safe Setup & Initialization
# ---------------------------------------------------------------------------
@app.cli.command("init-data")
def cli_init_data():
    """Seed synthetic sample flights, trains, buses, and hotels into DynamoDB."""
    try:
        inserted, skipped = seed_sample_inventory()
        click.echo(f"Seed complete: {inserted} items inserted, {skipped} existing items skipped.")
    except (ClientError, BotoCoreError, NoCredentialsError) as exc:
        click.echo(f"Error seeding DynamoDB: {exc}", err=True)
        raise SystemExit(1)


@app.cli.command("create-admin")
def cli_create_admin():
    """Create an administrator account securely without hardcoding credentials."""
    email = (os.environ.get("ADMIN_EMAIL") or click.prompt("Admin email")).strip().lower()
    full_name = (os.environ.get("ADMIN_NAME") or click.prompt("Admin full name", default="TravelGo Admin")).strip()
    password = os.environ.get("ADMIN_PASSWORD") or click.prompt(
        "Admin password (min 8 chars)", hide_input=True, confirmation_prompt=True
    )

    if not EMAIL_REGEX.match(email):
        click.echo("Invalid email address.", err=True)
        raise SystemExit(1)
    if len(password) < 8:
        click.echo("Password must be at least 8 characters.", err=True)
        raise SystemExit(1)

    admin_item = {
        "email": email,
        "user_id": str(uuid.uuid4()),
        "full_name": full_name,
        "password_hash": generate_password_hash(password),
        "role": "admin",
        "sns_status": "UNSUBSCRIBED",
        "created_at": _utc_now_iso(),
    }

    try:
        users_table = get_dynamodb_resource().Table(DDB_USERS_TABLE)
        users_table.put_item(
            Item=admin_item,
            ConditionExpression="attribute_not_exists(email)",
        )
        click.echo(f"Admin account created for {email}.")
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ConditionalCheckFailedException":
            click.echo(f"Account {email} already exists.", err=True)
        else:
            click.echo(f"DynamoDB error: {exc}", err=True)
        raise SystemExit(1)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="0.0.0.0", port=port, debug=_env_bool("FLASK_DEBUG", False))
