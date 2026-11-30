// Funções compartilhadas por todas as páginas
const SESSAO_CHAVE = 'usuarioLogado';

function obterSessao() {
  try { return JSON.parse(localStorage.getItem(SESSAO_CHAVE)); } catch (e) { return null; }
}

function exigirLogin() {
  const sessao = obterSessao();
  if (!sessao || !sessao.token) { window.location.href = 'index.html'; return null; }
  return sessao;
}

function sair() {
  const sessao = obterSessao();
  if (sessao && sessao.token) {
    fetch('/api/logout', { method: 'POST', headers: { Authorization: 'Bearer ' + sessao.token } }).catch(() => {});
  }
  localStorage.removeItem(SESSAO_CHAVE);
  window.location.href = 'index.html';
}

// fetch com token, JSON e tratamento de erro
async function api(url, opcoes = {}) {
  const { semRedirect, body, ...resto } = opcoes;
  const sessao = obterSessao();
  const headers = { ...(resto.headers || {}) };
  if (sessao && sessao.token) headers.Authorization = 'Bearer ' + sessao.token;
  if (body !== undefined) headers['Content-Type'] = 'application/json';

  const resp = await fetch(url, { ...resto, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
  let dados = null;
  try { dados = await resp.json(); } catch (e) { /* resposta sem corpo */ }

  if (resp.status === 401 && !semRedirect) {
    localStorage.removeItem(SESSAO_CHAVE);
    window.location.href = 'index.html';
    throw new Error('Sessão expirada.');
  }
  if (!resp.ok) throw new Error((dados && dados.erro) || 'Erro na requisição.');
  return dados;
}

// Evita XSS ao inserir texto do usuário via innerHTML
function escapeHtml(valor) {
  return String(valor === undefined || valor === null ? '' : valor).replace(/[&<>"']/g, (c) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
  ));
}

function formatarData(iso) {
  if (!iso) return '';
  const [a, m, d] = iso.split('-');
  return `${d}/${m}/${a}`;
}

const pad2 = (n) => String(n).padStart(2, '0');

// Data/hora LOCAIS (toISOString usa UTC e erra o dia à noite no Brasil)
function dataLocalISO(d = new Date()) {
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`;
}
function horaLocal(d = new Date()) {
  return `${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
}

function dataHoraTexto(item) {
  return formatarData(item.data) + (item.hora ? ' às ' + item.hora : '');
}
