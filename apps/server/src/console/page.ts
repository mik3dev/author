import type { Response } from 'express';

/** Renders a page of the console, with its section marked in the navigation. */
export const consolePages =
  (section: 'apps' | 'users' | 'keys' | 'audit') =>
  (res: Response, view: string, page: object): void => {
    const layout = 'console/layout';
    res.render(`console/${view}`, { layout, nav: { [section]: true }, ...page });
  };

/**
 * htmx puts this in the address bar instead of the URL that was posted to: it must be one that a
 * reload can get.
 */
export const pushUrl = (res: Response, url: string): Response => res.set('HX-Push-Url', url);

/** For a `<time>` element: to the minute, which is all that most pages need. */
export const timeView = (date: Date): { iso: string; text: string } => ({
  iso: date.toISOString(),
  text: `${date.toISOString().slice(0, 16).replace('T', ' ')} UTC`,
});

/** The same to the second, in a column that says that it is UTC. */
export const secondsView = (date: Date): { iso: string; text: string } => ({
  iso: date.toISOString(),
  text: date.toISOString().slice(0, 19).replace('T', ' '),
});
