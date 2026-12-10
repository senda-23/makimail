#!/usr/bin/env python3
"""Plant (on purpose) the two flaws of the demo branch. Never merge the result.

Usage: demo_patch.py REPO_DIR
"""
import sys
from pathlib import Path

repo = Path(sys.argv[1])


def replace(path: str, old: str, new: str) -> None:
    file = repo / path
    text = file.read_text()
    if text.count(old) != 1:
        sys.exit(f"demo_patch: expected text not found exactly once in {path}")
    file.write_text(text.replace(old, new))


# Flaw 1: SQL built with an f-string from the user's search words (SQL injection)
replace("app/mail/routes.py", "from sqlalchemy import func, or_, select\n",
        "from sqlalchemy import func, or_, select, text\n")
replace("app/mail/routes.py",
        '    page = db.paginate(_list_query(None, q), per_page=current_app.config["PAGE_SIZE"], error_out=False)\n',
        '''    like = q.lower().replace("%", "\\\\%").replace("_", "\\\\_")
    sql = f"""SELECT mail_items.id FROM mail_items JOIN messages ON messages.id = mail_items.message_id
              WHERE mail_items.owner_id = {current_user.id} AND mail_items.folder != 'trash'
              AND (lower(messages.subject) LIKE '%{like}%' ESCAPE '\\\\'
                   OR lower(messages.body) LIKE '%{like}%' ESCAPE '\\\\')"""
    ids = db.session.execute(text(sql)).scalars().all()
    stmt = select(MailItem).where(MailItem.id.in_(ids)).order_by(MailItem.id.desc())
    page = db.paginate(stmt, per_page=current_app.config["PAGE_SIZE"], error_out=False)
''')

# Flaw 2: a hardcoded key. It is FAKE (random characters, no real provider format).
fake = "".join(["q7Rk2pXv9LmN", "4tYw8ZcB3sHd", "6FgJ1aUe"])  # split: this file holds no secret
replace("app/config.py", "    PAGE_SIZE = 25\n",
        f'    PAGE_SIZE = 25\n    SEARCH_API_KEY = "{fake}"\n')
