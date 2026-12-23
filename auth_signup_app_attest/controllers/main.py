# Copyright 2026 mytime.click
# License AGPL-3.0 or later (https://www.gnu.org/licenses/agpl).

"""Account signup for a native iOS app.

The website's /web/signup form can be protected by a captcha, which a native app
can't solve. The app proves instead that the request comes from a genuine installation
of the app on a genuine Apple device (App Attest), bound to a one-time challenge and to
the account it signs up. On top of that, signups are rate limited per IP address and
follow the same rules as the website (signup must be open, unique email).
"""

import base64
import binascii
import logging
import secrets
import time

from odoo import Command, http
from odoo.exceptions import AccessDenied, UserError
from odoo.http import request
from odoo.http.session import authenticate
from odoo.tools import file_open
from odoo.tools.misc import consteq, hmac

from odoo.addons.auth_signup.controllers.main import AuthSignupHome
from odoo.addons.auth_signup.models.res_users import SignupError

from .. import app_attest
from ..rate_limit import check_rate_limit

_logger = logging.getLogger(__name__)

PARAM_PREFIX = "auth_signup_app_attest."
CHALLENGE_SCOPE = "auth_signup_app_attest.challenge"
# Long enough to fill in the form after the challenge was fetched.
CHALLENGE_LIFETIME = 15 * 60
# Requests per IP address and window (seconds), per server process.
RATE_LIMITS = {
    "challenge": (30, 3600),
    "signup": (5, 3600),
}
ROOT_CERTIFICATE_PATH = "auth_signup_app_attest/data/apple_app_attestation_root_ca.pem"


def _now():
    """Wall-clock time of the challenges (a function, so tests can move it)."""
    return time.time()


def _check_rate_limit(kind):
    check_rate_limit(f"auth_signup_app_attest.{kind}", *RATE_LIMITS[kind])


def _params():
    return request.env["ir.config_parameter"].sudo()


def _split(text):
    return [item.strip() for item in (text or "").split(",") if item.strip()]


class AppSignup(http.Controller):
    def _check_signup_enabled(self):
        # The same switch as the website's signup ("Free sign up").
        if request.env["res.users"].sudo()._get_signup_invitation_scope() != "b2c":
            raise UserError(
                request.env._("Creating an account is not possible at the moment.")
            )

    def _sign(self, payload):
        return hmac(request.env(su=True), CHALLENGE_SCOPE, payload)

    def _check_challenge(self, challenge):
        """A challenge is "<timestamp>.<random>.<signature>", signed by this server."""
        try:
            timestamp, random_part, signature = str(challenge).split(".")
            issued = int(timestamp)
        except ValueError as error:
            raise AccessDenied(request.env._("Invalid signup request.")) from error
        if not consteq(signature, self._sign(f"{timestamp}.{random_part}")):
            raise AccessDenied(request.env._("Invalid signup request."))
        if not 0 <= _now() - issued <= CHALLENGE_LIFETIME:
            raise UserError(
                request.env._("The signup request expired. Please try again.")
            )

    @http.route(
        "/auth_signup_app_attest/challenge",
        type="jsonrpc",
        auth="public",
        website=True,
        methods=["POST"],
    )
    def signup_challenge(self):
        """A one-time value the app attests together with the account data. Nothing
        is stored: the challenge is signed and carries its own timestamp."""
        self._check_signup_enabled()
        _check_rate_limit("challenge")
        payload = f"{int(_now())}.{secrets.token_urlsafe(16)}"
        return {
            "challenge": f"{payload}.{self._sign(payload)}",
            "expires_in": CHALLENGE_LIFETIME,
        }

    @http.route(
        "/auth_signup_app_attest/signup",
        type="jsonrpc",
        auth="public",
        website=True,
        methods=["POST"],
    )
    def signup(self, challenge, key_id, attestation, name, login, password):
        """Creates the account like /web/signup, after checking the App Attest
        attestation of ``key_id`` for the challenge and the account data.

        Returns what ``_app_signup_response`` returns: by default the session info
        of the new account, which is signed in."""
        self._check_signup_enabled()
        _check_rate_limit("signup")
        self._check_challenge(challenge)
        verified = self._verify_attestation(challenge, key_id, attestation, name, login)

        AttestKey = request.env["auth.app.attest.key"].sudo()
        key_id_text = base64.b64encode(verified.key_id).decode()
        if AttestKey.search_count([("key_id", "=", key_id_text)], limit=1):
            _logger.info("App signup with an already used App Attest key")
            raise AccessDenied(request.env._("Invalid signup request."))

        user = self._app_signup_create_user(name, login, password, "ios")
        AttestKey.create(
            {
                "key_id": key_id_text,
                "public_key": base64.b64encode(verified.public_key).decode(),
                "environment": verified.environment,
                "user_id": user.id,
            }
        )
        _logger.info(
            "Account created from the iOS app (%s), user %s",
            verified.environment,
            user.id,
        )
        return self._app_signup_response(user, password)

    @http.route(
        "/.well-known/apple-app-site-association",
        type="http",
        auth="public",
        methods=["GET"],
        sitemap=False,
    )
    def apple_app_site_association(self):
        """Universal links: the configured paths of this site open the app where it
        is installed (iOS, iPadOS, macOS, visionOS)."""
        app_id = _params().get_str(PARAM_PREFIX + "app_id")
        paths = _split(_params().get_str(PARAM_PREFIX + "app_link_paths"))
        details = (
            [{"appIDs": [app_id], "components": [{"/": path} for path in paths]}]
            if app_id and paths
            else []
        )
        return request.make_json_response({"applinks": {"details": details}})

    def _app_signup_create_user(self, name, login, password, platform):
        """Creates the account like /web/signup: same checks (unique email, valid
        address), same template user. App accounts are portal users and are marked
        with the ``platform`` they signed up on.

        Extension point: override to create the account in another state, for
        instance unconfirmed until the email address is verified."""
        qcontext = {
            "name": name,
            "login": login,
            "password": password,
            "confirm_password": password,
        }
        Users = request.env["res.users"].sudo()
        try:
            values = AuthSignupHome()._prepare_signup_values(
                qcontext, validate_email=True
            )
            with request.env.cr.savepoint():
                new_login, _password = Users.signup(values)
                user = Users.search(
                    Users._get_login_domain(new_login),
                    order=Users._get_login_order(),
                    limit=1,
                )
                self._make_app_user(user, platform)
        except (SignupError, AssertionError, ValueError) as error:
            _logger.warning("App signup failed: %s", error)
            raise UserError(request.env._("Could not create a new account.")) from error
        return user

    def _make_app_user(self, user, platform):
        """App accounts are portal users, whatever the signup template gives."""
        values = {"app_signup_platform": platform}
        if not user._is_portal():
            values["group_ids"] = [
                Command.set([request.env.ref("base.group_portal").id])
            ]
        user.write(values)

    def _app_signup_response(self, user, password):
        """What the app gets once the account is created. Like the website's signup:
        the "account created" email is sent and the account is signed in; returns the
        session info, like /web/session/authenticate, or ``{"uid": None}`` if a
        second factor is needed (which only the website can ask for).

        Extension point: override to answer differently, for instance to ask for an
        email confirmation code first."""
        template = request.env.ref(
            "auth_signup.mail_template_user_signup_account_created",
            raise_if_not_found=False,
        )
        if template:
            template.sudo().send_mail(user.id, force_send=True)
        credential = {"login": user.login, "password": password, "type": "password"}
        auth_info = authenticate(request.session, request.env, credential)
        if auth_info["uid"] != request.session.uid:
            return {"uid": None}
        return request.env["ir.http"].with_user(request.session.uid).session_info()

    def _verify_attestation(self, challenge, key_id, attestation, name, login):
        app_id = _params().get_str(PARAM_PREFIX + "app_id")
        if not app_id:
            raise UserError(
                request.env._("Creating an account in the app is not set up.")
            )
        try:
            key_id_bytes = base64.b64decode(key_id, validate=True)
            attestation_bytes = base64.b64decode(attestation, validate=True)
        except (binascii.Error, TypeError) as error:
            raise AccessDenied(request.env._("Invalid signup request.")) from error
        with file_open(ROOT_CERTIFICATE_PATH, "rb") as root_file:
            root_certificate = root_file.read()
        try:
            return app_attest.verify_attestation(
                attestation_bytes,
                key_id_bytes,
                app_attest.client_data_hash(challenge, login, name),
                app_id,
                root_certificate,
                allow_development=_params().get_bool(
                    PARAM_PREFIX + "allow_development"
                ),
            )
        except app_attest.AttestationError as error:
            _logger.info(
                "App signup rejected from %s: %s",
                request.httprequest.remote_addr,
                error,
            )
            raise AccessDenied(
                request.env._("This app could not be verified.")
            ) from error
