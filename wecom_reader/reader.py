"""Main WeComReader class — unified interface for WeCom chat data access."""

from typing import Optional

from .db.contact import build_user_map, get_group_members, list_contacts
from .db.message import get_messages, search_messages
from .db.session import list_sessions
from .sync import SnapshotStore


class WeComReader:
    """Initialize keys once with init(); queries refresh snapshots as needed."""

    def __init__(
        self,
        db_dir: Optional[str] = None,
        decrypted_dir: Optional[str] = None,
        key_map: Optional[dict] = None,
        *,
        key_dir: Optional[str] = None,
        account: Optional[str] = None,
    ):
        self._store = SnapshotStore(
            db_dir=db_dir,
            decrypted_dir=decrypted_dir,
            key_map=key_map,
            key_dir=key_dir,
            account=account,
        )
        self._user_map: Optional[dict] = None
        self._seen_generation: Optional[str] = None

    @property
    def db_dir(self) -> Optional[str]:
        return self._store.db_dir

    @property
    def decrypted_dir(self) -> str:
        return self._store.decrypted_dir

    def status(self) -> dict:
        """Inspect metadata without scanning memory or refreshing snapshots."""
        return self._store.status()

    def init(self, timeout: int = 120, verbose: bool = False) -> dict:
        """Extract and persist verified keys; does not decrypt any database."""
        return self._store.init(timeout=timeout, verbose=verbose)

    def refresh(self) -> dict:
        """Immediately check source changes and refresh using cached keys only."""
        result = self._store.refresh()
        self._user_map = None
        self._seen_generation = self._store.generation
        return result

    def _get_db_path(self, name: str) -> Optional[str]:
        path = self._store.db_path(name)
        if self._store.generation != self._seen_generation:
            self._user_map = None
            self._seen_generation = self._store.generation
        return path

    def _ensure_user_map(self):
        """Lazy-load user map for sender name resolution."""
        if self._user_map is not None:
            return
        user_db = self._get_db_path("user.db")
        self._user_map = build_user_map(user_db) if user_db else {}

    def list_sessions(
        self,
        limit: int = 50,
        offset: int = 0,
        keyword: Optional[str] = None,
        session_type: Optional[str] = None,
    ) -> list[dict]:
        """List WeCom sessions/conversations."""
        session_db = self._get_db_path("session.db")
        if not session_db:
            return []
        return list_sessions(session_db, limit=limit, offset=offset, keyword=keyword, session_type=session_type)

    def get_messages(
        self,
        conversation_id: str,
        limit: int = 50,
        offset: int = 0,
        since: Optional[int] = None,
        until: Optional[int] = None,
    ) -> list[dict]:
        """Get messages for a conversation."""
        msg_db = self._get_db_path("message.db")
        if not msg_db:
            return []

        self._ensure_user_map()
        messages = get_messages(
            msg_db, conversation_id, limit=limit, offset=offset, since=since, until=until
        )

        for msg in messages:
            sender_id = msg.get("sender_id")
            if sender_id and isinstance(sender_id, int) and sender_id in self._user_map:
                msg["sender_name"] = self._user_map[sender_id]

        return messages

    def search_messages(
        self,
        keyword: str,
        conversation_id: Optional[str] = None,
        limit: int = 50,
    ) -> list[dict]:
        """Search messages by keyword."""
        msg_db = self._get_db_path("message.db")
        if not msg_db:
            return []

        self._ensure_user_map()
        results = search_messages(msg_db, keyword, conversation_id=conversation_id, limit=limit)

        for msg in results:
            sender_id = msg.get("sender_id")
            if sender_id and isinstance(sender_id, int) and sender_id in self._user_map:
                msg["sender_name"] = self._user_map[sender_id]

        return results

    def contacts(
        self,
        keyword: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict]:
        """List contacts."""
        user_db = self._get_db_path("user.db")
        if not user_db:
            return []
        return list_contacts(user_db, keyword=keyword, limit=limit, offset=offset)

    def group_members(self, conversation_id: str) -> dict[int, str]:
        """Get all members, preferring nicknames, then contact names, then IDs."""
        session_db = self._get_db_path("session.db")
        if not session_db:
            return {}
        members = get_group_members(session_db, conversation_id)
        if any(not nickname for nickname in members.values()):
            self._ensure_user_map()
            return {
                uid: nickname or self._user_map.get(uid) or str(uid)
                for uid, nickname in members.items()
            }
        return members
