"""CLI entry point for wecom-reader.

All commands output JSON by default.
"""

import json
import sqlite3

import click

from .reader import WeComReader


def _json_output(data, pretty=True):
    """Print JSON to stdout."""
    kwargs = {"ensure_ascii": False}
    if pretty:
        kwargs["indent"] = 2
    click.echo(json.dumps(data, **kwargs))


class JsonGroup(click.Group):
    def invoke(self, ctx):
        try:
            return super().invoke(ctx)
        except (RuntimeError, ValueError, OSError, sqlite3.Error) as error:
            _json_output({"success": False, "error": str(error)})
            ctx.exit(1)


@click.group(cls=JsonGroup)
@click.option("--db-dir", envvar="WXWORK_DB_DIR", help="WeCom data directory")
@click.option("--decrypted-dir", envvar="WXWORK_DECRYPTED_DIR", help="Snapshot directory (default: user data directory, per account)")
@click.option("--key-dir", envvar="WXWORK_KEY_DIR", help="Key cache directory (default: user cache directory)")
@click.option("--account", help="Account ID from status (default: most recently active)")
@click.pass_context
def main(ctx, db_dir, decrypted_dir, key_dir, account):
    """wecom-reader — Read WeCom (企业微信) local chat history.

    Agent-reusable tool for querying WeCom chat data.
    All commands output JSON by default.
    """
    ctx.ensure_object(dict)
    ctx.obj["reader"] = WeComReader(db_dir=db_dir, decrypted_dir=decrypted_dir,
                                    key_dir=key_dir, account=account)


@main.command()
@click.option("--timeout", type=click.IntRange(min=1), default=120, help="Memory scan timeout per process (seconds)")
@click.option("--verbose", "-v", is_flag=True, help="Print progress")
@click.pass_context
def init(ctx, timeout, verbose):
    """Extract, verify and cache keys without decrypting databases.

    Requires: WXWork.exe running on Windows or Linux/Wine, memory read permission.
    """
    reader: WeComReader = ctx.obj["reader"]
    _json_output(reader.init(timeout=timeout, verbose=verbose))


@main.command()
@click.pass_context
def refresh(ctx):
    """Immediately update snapshots using cached keys; never scan process memory."""
    _json_output(ctx.obj["reader"].refresh())


@main.command()
@click.pass_context
def status(ctx):
    """Check status of decrypted WeCom data."""
    reader: WeComReader = ctx.obj["reader"]
    _json_output(reader.status())


@main.command()
@click.option("--limit", "-n", default=50, help="Max results")
@click.option("--offset", default=0, help="Pagination offset")
@click.option("--keyword", "-k", help="Filter by keyword")
@click.option("--type", "session_type", help="Filter by type (R/S/M/O/Y)")
@click.pass_context
def sessions(ctx, limit, offset, keyword, session_type):
    """List WeCom sessions/conversations."""
    reader: WeComReader = ctx.obj["reader"]
    result = reader.list_sessions(
        limit=limit, offset=offset, keyword=keyword, session_type=session_type
    )
    _json_output({"count": len(result), "sessions": result})


@main.command()
@click.argument("session_id")
@click.option("--limit", "-n", default=50, help="Max results")
@click.option("--offset", default=0, help="Pagination offset")
@click.option("--since", type=int, help="Unix timestamp filter (>=)")
@click.option("--until", type=int, help="Unix timestamp filter (<)")
@click.pass_context
def messages(ctx, session_id, limit, offset, since, until):
    """Get messages for a conversation.

    SESSION_ID: Conversation ID (e.g. R:12345, S:1_2, O:67890)
    """
    reader: WeComReader = ctx.obj["reader"]
    result = reader.get_messages(
        session_id, limit=limit, offset=offset, since=since, until=until
    )
    _json_output({"count": len(result), "messages": result})


@main.command()
@click.argument("keyword")
@click.option("--limit", "-n", default=50, help="Max results")
@click.option("--session", "session_id", help="Filter by session ID")
@click.pass_context
def search(ctx, keyword, limit, session_id):
    """Search messages by keyword."""
    reader: WeComReader = ctx.obj["reader"]
    result = reader.search_messages(keyword, conversation_id=session_id, limit=limit)
    _json_output({"count": len(result), "results": result})


@main.command()
@click.option("--keyword", "-k", help="Filter by name/account")
@click.option("--limit", "-n", default=100, help="Max results")
@click.option("--offset", default=0, help="Pagination offset")
@click.pass_context
def contacts(ctx, keyword, limit, offset):
    """List WeCom contacts."""
    reader: WeComReader = ctx.obj["reader"]
    result = reader.contacts(keyword=keyword, limit=limit, offset=offset)
    _json_output({"count": len(result), "contacts": result})


@main.command()
@click.argument("session_id")
@click.pass_context
def group_members(ctx, session_id):
    """Get group members for a conversation."""
    reader: WeComReader = ctx.obj["reader"]
    result = reader.group_members(session_id)
    _json_output({"count": len(result), "members": result})


if __name__ == "__main__":
    main()
