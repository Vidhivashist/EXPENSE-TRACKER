# Expense Tracker

A web app to track expenses, income, savings and budgets, with charts and reports.

## Features
- User accounts with hashed passwords, login attempt limit and password change
- Add, edit and delete expenses, with search and filters by text, category, date and amount
- Monthly budget with warnings, income tracking and savings goal
- Recurring expenses added automatically each month
- Custom categories, Shop view table and spending insights
- Charts for category spending and for income, spending and saving
- Dark mode, printable monthly report, CSV export and daily reminder notification

## Tech stack
Python (Flask), SQLite, HTML, CSS, JavaScript and Chart.js

## How to run
1. Install Python 3 and open this folder in a terminal.
2. Install Flask with `py -m pip install -r requirements.txt`
3. Start the app with `py app.py`
4. Open http://127.0.0.1:5000 in Chrome or Edge and create an account.

## Project structure
- app.py: Flask backend and REST API
- requirements.txt: Python dependencies
- static/index.html: frontend (HTML, CSS and JavaScript)

## Screenshots
![Dashboard](screenshots/dashboard.png)
![charts](screenshots/charts.png)

## Future improvements
Password reset, CSV import, hosting with HTTPS and push notifications on mobile.

Made by VIDHI VASHIST