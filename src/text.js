/** Convert Atlassian Document Format and Confluence storage XHTML to plain text, keeping line breaks. */

const BLOCK_TYPES = new Set(['paragraph', 'heading', 'codeBlock', 'listItem', 'blockquote', 'tableRow', 'rule', 'panel']);

function adfToText(node) {
  if (!node) return '';
  if (typeof node === 'string') return node;
  const out = [];
  const walk = (n) => {
    if (!n) return;
    if (n.type === 'text') out.push(n.text || '');
    else if (n.type === 'hardBreak') out.push('\n');
    else if (n.type === 'inlineCard' && n.attrs) out.push(n.attrs.url || '');
    if (Array.isArray(n.content)) n.content.forEach(walk);
    if (BLOCK_TYPES.has(n.type)) out.push('\n');
  };
  walk(node);
  return out.join('').replace(/\n{3,}/g, '\n\n').trim();
}

const ENTITIES = { '&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"', '&#39;': "'", '&nbsp;': ' ', '&ndash;': '\u2013', '&mdash;': '\u2014' };

function storageToText(xhtml) {
  return String(xhtml || '')
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(p|h[1-6]|li|tr|pre|div|blockquote)>/gi, '\n')
    .replace(/<[^>]+>/g, '')
    .replace(/&(amp|lt|gt|quot|#39|nbsp|ndash|mdash);/g, (m) => ENTITIES[m])
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

module.exports = { adfToText, storageToText };
