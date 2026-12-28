// When a request of htmx gets no answer, nothing on the page changes: without htmx the browser would
// show its error page. A request that timed out may still have done what it was for.
const MESSAGE =
  'The server cannot be reached, or did not answer in time. If you asked for a change, it may or ' +
  'may not have been made: reload the page to check before you try again.';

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
