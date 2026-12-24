import { resolveTemplate, type TemplateIdentity } from "../../../core/policy.ts";
import { quote } from "../../../util/quote.ts";

const EXPRESSION = /\{\{(.+?)\}\}/g;

/** A piece of text without a complete `{{…}}` is no template. */
export const isTemplate = (text: string): boolean => /\{\{.+?\}\}/.test(text);

/** Fills in facts about the caller. Throws when one is missing, so that a role never means more than it says. */
export function fillIdentity(text: string, identity: TemplateIdentity | undefined): string {
  if (!isTemplate(text)) return text;
  const failed = (why: string): Error => new Error(`template '${text}' could not be rendered -> ${why}`);
  if (/\{\{|\}\}/.test(text.replace(EXPRESSION, ""))) throw failed("unbalanced templating characters");
  return text.replace(EXPRESSION, (_all, expression: string) => {
    const value = resolveTemplate(expression, identity);
    if (value === undefined) throw failed(missing(expression.trim(), identity));
    // A user who may choose a name must not be able to choose a pattern.
    if (/[*+]/.test(value)) throw failed("globs and wildcards are not allowed in template result");
    return value;
  });
}

function missing(expression: string, identity: TemplateIdentity | undefined): string {
  const accessor = /^identity\.entity\.aliases\.([^.]+)\../.exec(expression)?.[1];
  if (accessor && !identity?.entity?.aliases.some((alias) => alias.mountAccessor === accessor)) return "alias not found";
  const group = /^identity\.groups\.(ids|names)\.(.+?)\.(?:id|name|metadata\..+)$/.exec(expression);
  if (group && !identity?.groups.some((g) => (group[1] === "ids" ? g.id : g.name) === group[2])) return `entity is not a member of group ${quote(group[2]!)}`;
  return "no value could be found for one of the template directives";
}
