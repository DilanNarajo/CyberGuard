/**
 * Render mínimo y seguro de Markdown (respuestas de la IA y reportes).
 * Primero se escapa TODO el HTML y después se aplican las marcas permitidas,
 * así un texto malicioso nunca puede inyectar <script> en la página.
 */
export function escapeHtml(str: unknown): string {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function renderMarkdown(md: string): string {
  let html = escapeHtml(md);

  // Tablas Markdown (los modelos como Groq suelen responder con tablas)
  html = html.replace(/(^\|.*\|[ \t]*\r?$\n?)+/gm, (block) => {
    const rows = block
      .trim()
      .split(/\r?\n/)
      .filter((r) => !/^\|[\s:|-]+\|$/.test(r.trim()));
    const body = rows
      .map((r, i) => {
        const tag = i === 0 ? "th" : "td";
        const cells = r.trim().replace(/^\||\|$/g, "").split("|").map((c) => c.trim());
        return `<tr>${cells.map((c) => `<${tag}>${c}</${tag}>`).join("")}</tr>`;
      })
      .join("");
    return `<div class="md-table-wrap"><table>${body}</table></div>`;
  });

  html = html.replace(/^-{3,}\s*$/gm, "<hr>");
  html = html.replace(/^#### (.+)$/gm, "<h4>$1</h4>");
  html = html.replace(/^### (.+)$/gm, "<h3>$1</h3>");
  html = html.replace(/^## (.+)$/gm, "<h2>$1</h2>");
  html = html.replace(/^# (.+)$/gm, "<h1>$1</h1>");
  html = html.replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>");
  html = html.replace(/(^|[^*])\*([^*\n]+)\*/g, "$1<em>$2</em>");
  html = html.replace(/`([^`]+)`/g, "<code>$1</code>");
  html = html.replace(/^\s*[-*] (.+)$/gm, "<li>$1</li>");
  html = html.replace(/^\s*\d+\. (.+)$/gm, "<li>$1</li>");
  html = html.replace(/(<li>.*<\/li>\n?)+/g, (m) => `<ul>${m}</ul>`);
  html = html.replace(/\n{2,}/g, "</p><p>");
  html = html.replace(/\n/g, "<br>");
  html = html.replace(/<br>\s*(<\/?(ul|li|h\d|table|div|hr|tr))/g, "$1");
  return `<p>${html}</p>`;
}
