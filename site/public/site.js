const root = document.documentElement;
const theme = document.querySelector('#theme');
function setTheme(mode) {
  root.dataset.palette = mode;
  const dark = mode === 'dark';
  theme.querySelector('use').setAttribute('href', 'media/icons.svg#' + (dark ? 'sun' : 'moon'));
  theme.setAttribute('aria-label', 'Switch to ' + (dark ? 'light' : 'dark') + ' mode');
  document.querySelector('[name=theme-color]').content = dark ? '#06080d' : '#f3f7fb';
}
setTheme(root.dataset.palette || 'dark');
theme.onclick = () => {
  setTheme(root.dataset.palette === 'dark' ? 'light' : 'dark');
  try {
    localStorage.setItem('signet-theme', root.dataset.palette);
  } catch {}
};
const menu = document.querySelector('#menu');
function toggle(open) {
  menu.setAttribute('aria-expanded', String(open));
  root.classList.toggle('open', open);
}
menu.onclick = () => toggle(!root.classList.contains('open'));
document.querySelector('header').addEventListener('click', (e) => {
  if (e.target.closest('a')) toggle(false);
});
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && root.classList.contains('open')) {
    toggle(false);
    menu.focus();
  }
});
matchMedia('(min-width: 801px)').addEventListener('change', () => toggle(false));
const outcomes = {
  18: ['allow', 'Allowed', 'Under Maya’s $30 review threshold.', 'API call', 'Refund issued', 'circle-check'],
  40: ['review', 'Needs approval', 'Maya reviews refunds over $30.', 'On hold', 'Awaiting Maya', 'clock-3'],
  120: ['block', 'Blocked', 'Exceeds the $100 budget.', 'Stopped', 'No API call', 'ban'],
};
const hero = document.querySelector('.hero');
const stage = document.querySelector('.stage');
const buttons = document.querySelectorAll('[data-price]');
for (const button of buttons)
  button.addEventListener('click', () => {
    const price = button.dataset.price;
    const [state, decision, note, call, status, icon] = outcomes[price];
    for (const choice of buttons) choice.setAttribute('aria-pressed', String(choice === button));
    hero.dataset.state = stage.dataset.state = state;
    document.querySelector('#amount').textContent = '$' + price + ' refund';
    document.querySelector('#call').textContent = call;
    document.querySelector('#status').textContent = status;
    document.querySelector('.outcome strong').lastChild.textContent = decision;
    document.querySelector('.outcome > span').textContent = note;
    document.querySelector('.outcome use').setAttribute('href', 'media/icons.svg#' + icon);
    for (const dot of stage.querySelectorAll('i')) dot.replaceWith(dot.cloneNode());
  });
