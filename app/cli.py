"""Tiny operator CLI.

Usage:
    python -m app.cli seed              # create a demo org with sample incidents
    python -m app.cli reset-db          # drop and recreate all tables (development only)
"""
from __future__ import annotations

import argparse
import asyncio
import sys

from sqlalchemy import select

from app.db import Base, SessionLocal, engine, init_db
from app.models import Organization, User
from app.parsers import parse_content
from app.pipeline import run_pipeline
from app.security import Principal, hash_password, validate_email
from app.config import PLANS, settings


def reset_db() -> None:
    import app.models  # noqa: F401

    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    print("Database reset.")


def seed(email: str, password: str, org_name: str) -> None:
    init_db()
    email = validate_email(email)
    with SessionLocal() as db:
        if db.scalar(select(User).where(User.email == email)) is not None:
            print(f"User {email} already exists.")
            return
        plan = PLANS["pilot"]
        org = Organization(
            name=org_name,
            slug=f"demo-{org_name.lower().replace(' ', '-')[:30]}",
            plan="pilot",
            monthly_incident_limit=plan["incident_limit"],
            seat_limit=plan["seats"],
        )
        db.add(org)
        db.flush()
        user = User(
            org_id=org.id,
            email=email,
            name="Demo Owner",
            role="owner",
            password_hash=hash_password(password),
        )
        db.add(user)
        db.commit()
        principal = Principal(org_id=org.id, role="owner", actor_type="user", user_id=user.id, email=email, name="Demo Owner")
        org_id = org.id

        async def _run_sample() -> None:
            events = []
            formats = []
            sample_dir = settings.samples_dir / "attack"
            for name in ("ssh.log", "access.log", "bash_history"):
                path = sample_dir / name
                if path.exists():
                    fmt, parsed = parse_content(name, path.read_text(encoding="utf-8"))
                    if parsed:
                        events.extend(parsed)
                        formats.append(fmt)
            if events:
                result = await run_pipeline(
                    db, org=org, principal=principal, events=events, source_name="sample:attack", formats=sorted(set(formats))
                )
                print(f"Seeded {result.stats.incidents_created} incident(s) from {result.stats.events_parsed} events.")

        asyncio.run(_run_sample())
        print(f"Demo org created: {org_name}")
        print(f"Login: {email} / {password}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Kavach AI operator CLI")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("reset-db", help="Drop and recreate all tables (development only)")
    seed_p = sub.add_parser("seed", help="Create a demo organisation with sample incidents")
    seed_p.add_argument("--email", default="demo@kavach.local")
    seed_p.add_argument("--password", default="KavachDemo123!")
    seed_p.add_argument("--org", default="Kavach Demo MSSP")
    args = parser.parse_args()
    if args.command == "reset-db":
        if settings.env == "prod":
            print("Refusing to reset the database in production.", file=sys.stderr)
            sys.exit(1)
        reset_db()
    elif args.command == "seed":
        seed(args.email, args.password, args.org)


if __name__ == "__main__":
    main()
