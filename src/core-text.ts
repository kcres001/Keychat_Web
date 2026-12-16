// Texts that the Rust core writes into the database (group system messages, message previews) are
// English sentences. They are stored data, so other languages are produced here, at display time:
// the stored sentence is matched back to its pattern and shown through t(). Keep the patterns in
// step with rust/w0-probe/src/{signal_group,mls_group,keychat_wire}.rs.
import { currentLang, t } from './i18n';

/** Leading labels of previews / summaries. */
const LABELS: readonly string[] = [
  '[Image]',
  '[Video]',
  '[Voice]',
  '[File]',
  '[Cashu group transfer]',
  '[Cashu red packet]',
  '[Lightning invoice]',
  '[Ark transfer]',
];

/** Sentence patterns, most specific first. Capture groups become {0}, {1}... */
const RULES: ReadonlyArray<readonly [RegExp, string]> = [
  [/^You created the MLS group “(.+)”$/, 'You created the MLS group “{0}”'],
  [/^You created the group “(.+)”$/, 'You created the group “{0}”'],
  [/^You invited (.+) to the group$/, 'You invited {0} to the group'],
  [/^You removed (.+) from the group$/, 'You removed {0} from the group'],
  [/^You rotated the group key \(epoch (\d+)\)$/, 'You rotated the group key (epoch {0})'],
  [/^You renamed the group to “(.+)”$/, 'You renamed the group to “{0}”'],
  [/^You dissolved the group$/, 'You dissolved the group'],
  [/^You left the group$/, 'You left the group'],
  [/^(.+) removed you from the group$/, '{0} removed you from the group'],
  [/^(.+) invited you to the MLS group “(.+)”$/, '{0} invited you to the MLS group “{1}”'],
  [/^(.+) invited you to the group “(.+)”$/, '{0} invited you to the group “{1}”'],
  [/^(.+) invited (.+) to the group$/, '{0} invited {1} to the group'],
  [/^(.+) removed (.+) from the group$/, '{0} removed {1} from the group'],
  [/^(.+) left and the group key was updated \(epoch (\d+)\)$/, '{0} left and the group key was updated (epoch {1})'],
  [/^(.+) renamed the group to “(.+)”$/, '{0} renamed the group to “{1}”'],
  [/^(.+) created the group “(.+)”$/, '{0} created the group “{1}”'],
  [/^(.+) dissolved the group$/, '{0} dissolved the group'],
  [/^(.+) updated the group profile$/, '{0} updated the group profile'],
  [/^(.+) changed the group description$/, '{0} changed the group description'],
  [/^(.+) rotated the group key \(epoch (\d+)\)$/, '{0} rotated the group key (epoch {1})'],
  [/^(.+) declined the invitation \((.+)\) and was removed from the group$/, '{0} declined the invitation ({1}) and was removed from the group'],
  [/^(.+) declined the invitation and was removed from the group$/, '{0} declined the invitation and was removed from the group'],
  [/^(.+) left the group$/, '{0} left the group'],
  [/^(.+) joined the group$/, '{0} joined the group'],
];

/** A captured name or name list: "you" is the user, ", " separates names. */
function names(raw: string): string {
  return raw
    .split(', ')
    .map((n) => (n === 'you' ? t('you') : n))
    .reduce((a, b) => t('{0}, {1}', a, b));
}

function sentence(s: string): string {
  for (const [re, en] of RULES) {
    const m = re.exec(s);
    if (m) return t(en, ...m.slice(1).map(names));
  }
  for (const label of LABELS) if (s.startsWith(label)) return t(label) + s.slice(label.length);
  return s;
}

/** Display form of a text written by the core. Unknown texts (user messages) come back unchanged. */
export function coreText(s: string): string;
export function coreText(s: string | null | undefined): string | null | undefined;
export function coreText(s: string | null | undefined): string | null | undefined {
  if (!s || currentLang() === 'en') return s;
  return s
    .split('; ')
    .map(sentence)
    .reduce((a, b) => t('{0}; {1}', a, b));
}
