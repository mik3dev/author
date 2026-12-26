const CONTROL = /\p{Cc}/u;
const NAME_MAX = 100;

/** The name of a user or an app without the spaces around it, or undefined when it is not one. */
export function parseName(value: string | undefined): string | undefined {
  const name = (value ?? '').trim();
  const length = [...name].length;
  return length >= 1 && length <= NAME_MAX && !CONTROL.test(name) ? name : undefined;
}
