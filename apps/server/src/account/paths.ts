/** Where everybody sees their own events. */
export const ACTIVITY = '/account/activity';

/**
 * The one word that `to` may have in the login, which then leads to `ACTIVITY`. A word and not an
 * address: nothing that was sent ever becomes a part of where the browser goes.
 */
export const TO_ACTIVITY = 'activity';

/** An address of the login, which keeps that word. */
export const toActivity = (path: string): string => `${path}?to=${TO_ACTIVITY}`;
