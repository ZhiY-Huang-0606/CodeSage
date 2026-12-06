#!/usr/bin/env python3
"""Demo script — run a sample security audit to verify CodeSage is working."""

import argparse
import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
logger = logging.getLogger(__name__)

# Sample vulnerable code for testing
SAMPLE_CODE = {
    "python_sqli": '''
"""User service with SQL injection vulnerability."""

import sqlite3
from flask import request

def get_user(username):
    """Get user by username. VULNERABLE: SQL injection."""
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # VULNERABILITY: String formatting in SQL query
    query = f"SELECT * FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return cursor.fetchone()


def get_user_safe(username):
    """Get user by username. SAFE: parameterized query."""
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE username = ?"
    cursor.execute(query, (username,))
    return cursor.fetchone()


@app.route("/user/<username>")
def user_profile(username):
    """User profile endpoint."""
    user = get_user(username)
    if user:
        return {"id": user[0], "name": user[1], "email": user[2]}
    return {"error": "User not found"}, 404
''',

    "python_hardcoded": '''
"""Configuration with hardcoded credentials."""

import os

# VULNERABILITY: Hardcoded credentials
DATABASE_PASSWORD = "MySecretPassword123!"
API_KEY = "sk-abc123def456ghi789jkl"
AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"


def connect_db():
    """Connect to database with hardcoded password."""
    import psycopg2
    return psycopg2.connect(
        host="localhost",
        user="admin",
        password=DATABASE_PASSWORD,
        database="myapp",
    )


def call_api():
    """Call external API."""
    import requests
    headers = {"Authorization": f"Bearer {API_KEY}"}
    return requests.get("https://api.example.com/data", headers=headers)
''',

    "javascript_xss": '''
/**
 * User profile component with XSS vulnerability.
 */

function displayUserProfile(user) {
    const profileDiv = document.getElementById('profile');

    // VULNERABILITY: Direct innerHTML assignment with user data
    profileDiv.innerHTML = `
        <h2>${user.name}</h2>
        <p>${user.bio}</p>
        <p>Email: ${user.email}</p>
    `;
}

function displayUserProfileSafe(user) {
    const profileDiv = document.getElementById('profile');

    // SAFE: Use textContent or proper sanitization
    const nameEl = document.createElement('h2');
    nameEl.textContent = user.name;

    const bioEl = document.createElement('p');
    bioEl.textContent = user.bio;

    profileDiv.appendChild(nameEl);
    profileDiv.appendChild(bioEl);
}
''',

    "c_buffer_overflow": '''
#include <stdio.h>
#include <string.h>

/**
 * VULNERABLE: Buffer overflow in copy_user_input.
 */
void copy_user_input(const char* input) {
    char buffer[64];
    // VULNERABILITY: No bounds checking — buffer overflow
    strcpy(buffer, input);
    printf("Copied: %s\\n", buffer);
}

/**
 * SAFE: Uses strncpy with bounds check.
 */
void copy_user_input_safe(const char* input) {
    char buffer[64];
    strncpy(buffer, input, sizeof(buffer) - 1);
    buffer[sizeof(buffer) - 1] = '\\0';
    printf("Copied: %s\\n", buffer);
}
''',

    "java_sqli": '''
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;
import java.sql.PreparedStatement;
import java.sql.ResultSet;

public class UserService {

    /**
     * VULNERABLE: SQL injection via string concatenation.
     */
    public ResultSet getUser(String username) throws Exception {
        Connection conn = DriverManager.getConnection("jdbc:mysql://localhost/db");
        Statement stmt = conn.createStatement();
        String query = "SELECT * FROM users WHERE username = '" + username + "'";
        return stmt.executeQuery(query);
    }

    /**
     * SAFE: Parameterized query with PreparedStatement.
     */
    public ResultSet getUserSafe(String username) throws Exception {
        Connection conn = DriverManager.getConnection("jdbc:mysql://localhost/db");
        String query = "SELECT * FROM users WHERE username = ?";
        PreparedStatement stmt = conn.prepareStatement(query);
        stmt.setString(1, username);
        return stmt.executeQuery();
    }
}
''',
}


def main():
    parser = argparse.ArgumentParser(description="Run CodeSage demo audit")
    parser.add_argument("--backend", default=None, help="LLM backend (uses .env setting if omitted)")
    parser.add_argument("--model", default=None, help="LLM model (uses .env setting if omitted)")
    parser.add_argument("--sample", choices=list(SAMPLE_CODE.keys()),
                       default="python_sqli", help="Sample to audit")
    parser.add_argument("--code", default=None, help="Custom code to audit")
    parser.add_argument("--file", default=None, help="File to audit")
    args = parser.parse_args()

    from codesage.agents.workflow import CodeAuditWorkflow
    from codesage.knowledge import build_knowledge_base

    # Build knowledge base first
    logger.info("Initializing knowledge base...")
    build_knowledge_base()

    # Create workflow
    workflow = CodeAuditWorkflow(
        llm_backend=args.backend,
        model_name=args.model,
    )

    # Determine what to audit
    if args.file:
        result = workflow.run(args.file)
    elif args.code:
        result = workflow.run(
            filepath="<custom>",
            source_code=args.code,
            language="python",
        )
    else:
        sample_name = args.sample
        code = SAMPLE_CODE[sample_name]

        # Detect language from sample name
        if sample_name.startswith("python"):
            lang = "python"
        elif sample_name.startswith("javascript"):
            lang = "javascript"
        elif sample_name.startswith("c_"):
            lang = "c"
        elif sample_name.startswith("java"):
            lang = "java"
        else:
            lang = "python"

        logger.info("Running demo audit on sample: %s (%s)", sample_name, lang)
        result = workflow.run(
            filepath=f"samples/{sample_name}",
            source_code=code,
            language=lang,
        )

    # Print results
    if result.tasks:
        task = result.tasks[0]
        print("\n" + "=" * 60)
        print(f"  CodeSage Audit Report: {task.filepath}")
        print("=" * 60)

        if task.error:
            print(f"  Error: {task.error}")

        print(f"  Status: {task.status.value}")
        print(f"  Vulnerabilities found: {len(task.vulnerabilities)}")
        print(f"  Fixes generated: {len(task.fixes)}")
        print(f"  Time: {result.execution_time_seconds:.2f}s")

        for v in task.vulnerabilities:
            print(f"\n  [{v.severity.upper()}] {v.cwe_id} - {v.cwe_name}")
            print(f"    Line: {v.line_number}")
            print(f"    Function: {v.function_name}")
            print(f"    Description: {v.description}")
            print(f"    Impact: {v.impact}")

        for f in task.fixes:
            print(f"\n  --- Fix for {f.vuln_cwe_id} ---")
            print(f"    Verified: {f.verification_passed}")
            if f.verification_message:
                print(f"    Verify Msg: {f.verification_message}")
            print(f"    Explanation: {f.explanation[:200]}...")
            if f.diff:
                print(f"    Diff:\n{f.diff[:300]}")

    print("\n" + "=" * 60)


if __name__ == "__main__":
    main()
