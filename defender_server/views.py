"""The browser app's pages, plus registration of every feature.

The dashboard UI is a single-page app built from dashboard/ (Vite, React,
Astryx) into static/app/. Every page URL answers with its index.html; the app
then reads its data from the JSON API in uiapi.py, which owns login, logout
and every action. Bookmarked URLs from the old server-rendered pages keep
working because the app uses the same paths.
"""

import os

from defender_server.web import STATIC_DIR, HTTPError, Response

APP_INDEX = os.path.join(STATIC_DIR, "app", "index.html")

# Page paths the app routes itself. Unknown paths get the same page with a
# 404 status (App.error), so the app can show its own "not found".
PAGES = ("/", "/login", "/agents", "/agents/<int:id>", "/agents/<int:id>/config", "/events",
         "/events/<int:id>", "/config", "/config/versions/<int:id>", "/fleet", "/audit")


def app_page(status=200):
    try:
        with open(APP_INDEX, "rb") as fh:
            body = fh.read()
    except OSError:
        raise HTTPError(500, "the dashboard app is not built: run `npm run build` in dashboard/")
    return Response(body, status)


def index(app, req):
    return app_page()


def register(app):
    for path in PAGES:
        # The page itself is public; the app asks /api/ui/session and shows
        # the sign-in form when there is no session.
        app.router.add("GET", path, index, login=False)
    for module in feature_modules():
        module.register(app)


def feature_modules():
    """Feature modules, each with register(app)."""
    from defender_server import agents, commands, configs, events, fleet, uiapi
    return [agents, events, configs, commands, fleet, uiapi]
