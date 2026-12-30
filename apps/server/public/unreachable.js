// When a request of htmx gets no answer, nothing on the page changes: without htmx the browser
// would show its error page. A request that timed out may still have done what it was for.

// Not "reload": the address changes only with an answer, so after a form a reload would show it
// empty.
const MESSAGE =
  'The server cannot be reached, or did not answer in time. A change that you asked for may or ' +
  'may not have been made: open Apps, Users or Keys from the menu and check before you try again.';

// Looked up each time: htmx replaces the whole body.
function say(text) {
  const region = document.querySelector('.unreachable');
  if (region) region.textContent = text;
}

for (const failure of ['htmx:sendError', 'htmx:timeout']) {
  document.addEventListener(failure, () => say(MESSAGE));
}
// Any answer, an error page too: the server is there again.
document.addEventListener('htmx:beforeOnLoad', () => say(''));
