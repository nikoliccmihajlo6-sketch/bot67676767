import datetime as dt
import hashlib
import hmac
import os
import secrets
from typing import Optional

import aiohttp
import discord
from discord import app_commands

DISCORD_TOKEN = os.environ["DISCORD_TOKEN"]
SUPABASE_URL = os.environ["SUPABASE_URL"].rstrip("/")
SUPABASE_SERVICE_ROLE_KEY = os.environ["SUPABASE_SERVICE_ROLE_KEY"]
AUTH_PEPPER = os.environ["AUTH_PEPPER"].encode("utf-8")

# Optional: restrict commands to a specific Discord user ID (leave empty to allow server admins)
OWNER_ID = int(os.environ.get("BOT_OWNER_ID", "0"))


def hash_key(raw_key: str) -> str:
    normalized = raw_key.strip()
    return hmac.new(AUTH_PEPPER, normalized.encode("utf-8"), hashlib.sha256).hexdigest()


def is_authorized(interaction: discord.Interaction) -> bool:
    if OWNER_ID and interaction.user.id == OWNER_ID:
        return True
    if interaction.guild and isinstance(interaction.user, discord.Member):
        return interaction.user.guild_permissions.administrator
    return False


def supabase_headers(prefer: str = "return=representation") -> dict[str, str]:
    return {
        "apikey": SUPABASE_SERVICE_ROLE_KEY,
        "Authorization": f"Bearer {SUPABASE_SERVICE_ROLE_KEY}",
        "Content-Type": "application/json",
        "Prefer": prefer,
    }


class NexusBot(discord.Client):
    def __init__(self) -> None:
        intents = discord.Intents.default()
        super().__init__(intents=intents)
        self.tree = app_commands.CommandTree(self)
        self.http_session: Optional[aiohttp.ClientSession] = None

    async def setup_hook(self) -> None:
        self.http_session = aiohttp.ClientSession()
        await self.tree.sync()

    async def close(self) -> None:
        if self.http_session:
            await self.http_session.close()
        await super().close()


bot = NexusBot()


@bot.tree.command(name="genkey", description="Generate a new Nexus access key")
@app_commands.describe(
    label="Optional label or buyer note",
    days="Optional expiration in days (omit for lifetime)",
    user="Optional Discord user to associate with the key",
)
async def genkey(
    interaction: discord.Interaction,
    label: Optional[str] = None,
    days: Optional[int] = None,
    user: Optional[discord.User] = None,
) -> None:
    if not is_authorized(interaction):
        await interaction.response.send_message("Admin only.", ephemeral=True)
        return

    await interaction.response.defer(ephemeral=True)

    raw_key = f"NX-{secrets.token_urlsafe(18)}"
    key_hash = hash_key(raw_key)

    expires_at = None
    if days is not None:
        if days <= 0:
            await interaction.followup.send("`days` must be greater than 0.", ephemeral=True)
            return
        expires_at = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=days)).isoformat()

    payload = {
        "key_hash": key_hash,
        "label": label,
        "discord_user_id": str(user.id) if user else None,
        "active": True,
        "expires_at": expires_at,
    }

    assert bot.http_session is not None
    url = f"{SUPABASE_URL}/rest/v1/access_keys"
    async with bot.http_session.post(url, headers=supabase_headers(), json=payload) as resp:
        if resp.status not in (200, 201):
            text = await resp.text()
            await interaction.followup.send(f"Supabase error ({resp.status}): `{text[:500]}`", ephemeral=True)
            return

    exp_line = f"\nExpires: `{expires_at}`" if expires_at else "\nExpires: `never`"
    user_line = f"\nUser: <@{user.id}>" if user else ""
    await interaction.followup.send(
        f"Generated key (shown once):\n`{raw_key}`{user_line}{exp_line}",
        ephemeral=True,
    )


@bot.tree.command(name="blacklist", description="Blacklist and deactivate a Nexus access key")
@app_commands.describe(
    key="The raw access key to blacklist",
    reason="Optional reason for blacklisting",
)
async def blacklist(
    interaction: discord.Interaction,
    key: str,
    reason: Optional[str] = None,
) -> None:
    if not is_authorized(interaction):
        await interaction.response.send_message("Admin only.", ephemeral=True)
        return

    await interaction.response.defer(ephemeral=True)
    key_hash = hash_key(key)
    assert bot.http_session is not None

    # 1. Upsert into blacklisted_keys
    bl_url = f"{SUPABASE_URL}/rest/v1/blacklisted_keys?on_conflict=key_hash"
    bl_headers = supabase_headers("resolution=merge-duplicates,return=minimal")
    bl_payload = {
        "key_hash": key_hash,
        "reason": reason,
        "blacklisted_by": str(interaction.user.id),
    }
    async with bot.http_session.post(bl_url, headers=bl_headers, json=bl_payload) as resp:
        if resp.status not in (200, 201, 204):
            text = await resp.text()
            await interaction.followup.send(f"Blacklist error ({resp.status}): `{text[:500]}`", ephemeral=True)
            return

    # 2. Deactivate in access_keys if present
    ak_url = f"{SUPABASE_URL}/rest/v1/access_keys?key_hash=eq.{key_hash}"
    async with bot.http_session.patch(ak_url, headers=supabase_headers("return=minimal"), json={"active": False}) as resp:
        if resp.status not in (200, 204):
            text = await resp.text()
            await interaction.followup.send(f"Deactivate error ({resp.status}): `{text[:500]}`", ephemeral=True)
            return

    await interaction.followup.send(
        f"Blacklisted key hash `{key_hash[:12]}…`." + (f"\nReason: {reason}" if reason else ""),
        ephemeral=True,
    )


@bot.tree.command(name="unblacklist", description="Remove a key from the blacklist")
@app_commands.describe(
    key="The raw access key to unblacklist",
    reactivate="Also set active=true in access_keys",
)
async def unblacklist(
    interaction: discord.Interaction,
    key: str,
    reactivate: bool = False,
) -> None:
    if not is_authorized(interaction):
        await interaction.response.send_message("Admin only.", ephemeral=True)
        return

    await interaction.response.defer(ephemeral=True)
    key_hash = hash_key(key)
    assert bot.http_session is not None

    bl_url = f"{SUPABASE_URL}/rest/v1/blacklisted_keys?key_hash=eq.{key_hash}"
    async with bot.http_session.delete(bl_url, headers=supabase_headers("return=minimal")) as resp:
        if resp.status not in (200, 204):
            text = await resp.text()
            await interaction.followup.send(f"Unblacklist error ({resp.status}): `{text[:500]}`", ephemeral=True)
            return

    if reactivate:
        ak_url = f"{SUPABASE_URL}/rest/v1/access_keys?key_hash=eq.{key_hash}"
        async with bot.http_session.patch(ak_url, headers=supabase_headers("return=minimal"), json={"active": True}) as resp:
            if resp.status not in (200, 204):
                text = await resp.text()
                await interaction.followup.send(f"Reactivate error ({resp.status}): `{text[:500]}`", ephemeral=True)
                return

    await interaction.followup.send(
        f"Removed `{key_hash[:12]}…` from blacklist." + (" (reactivated)" if reactivate else ""),
        ephemeral=True,
    )


if __name__ == "__main__":
    bot.run(DISCORD_TOKEN)