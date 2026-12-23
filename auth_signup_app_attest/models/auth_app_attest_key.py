# Copyright 2026 mytime.click
# License AGPL-3.0 or later (https://www.gnu.org/licenses/agpl).

from odoo import fields, models


class AuthAppAttestKey(models.Model):
    """An attested key of an app installation that signed up an account.

    Each key may sign up one account only: a second signup with the same attestation
    is rejected. The public key is kept to verify assertions of the same installation
    later.
    """

    _name = "auth.app.attest.key"
    _description = "App Attest Key"
    _rec_name = "key_id"
    _order = "create_date desc"

    key_id = fields.Char(
        required=True,
        readonly=True,
        index=True,
        help="Key identifier (base64) from DCAppAttestService, the SHA-256 of the "
        "public key.",
    )
    public_key = fields.Char(
        readonly=True, help="Attested public key, uncompressed EC point (base64)."
    )
    environment = fields.Selection(
        [("production", "iOS (production)"), ("development", "iOS (development)")],
        required=True,
        readonly=True,
    )
    user_id = fields.Many2one(
        "res.users",
        string="Signed up user",
        readonly=True,
        ondelete="cascade",
    )

    _key_id_uniq = models.Constraint(
        "UNIQUE(key_id)", "This attested key has already been used."
    )
