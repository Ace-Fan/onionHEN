/* Copyright (C) 2026 OnionHEN
 *
 * Home screen features managed from the Toolbox:
 *   - Welcome Hub (NPXS40063) visibility toggle in /system_data/priv/mms/app.db
 *   - Art logos for installed games (PlayStation Store LOGO assets written to
 *     /user/appmeta/<TID>/logo.png and referenced by logoImageInfo)
 */
#pragma once

#include <onion/settings.hpp>

namespace onion::daemon::home_features {

/** Start the background worker that applies both features. */
bool start() noexcept;

/** Stop and join the background worker. */
void stop() noexcept;

/**
 * Queue reconciliation after settings changed (or first load).
 * May be called from any thread; never blocks on I/O.
 */
void notify_settings(const onion::Settings &previous,
                     const onion::Settings &next, bool was_loaded) noexcept;

/**
 * Wake the worker to re-check locale and Welcome Hub state after an external
 * event (SceShellUI respawned, console resumed).  Event-driven counterpart
 * to the app.db vnode watch; never blocks on I/O.
 */
void notify_system_event() noexcept;

/** Synchronous helpers (exposed for tests/future IPC). */
bool welcome_hub_apply(bool enabled, bool *changed);
int art_logo_sync(bool enabled);

} // namespace onion::daemon::home_features
