import React, { useEffect, useRef, useState } from 'react';
import Link from '@docusaurus/Link';

type Page = { title: string; url: string; text: string };

export default function SearchBar() {
  const dialog = useRef<HTMLDialogElement>(null);
  const field = useRef<HTMLInputElement>(null);
  const [pages, setPages] = useState<Page[]>([]);
  const [query, setQuery] = useState('');
  const [failed, setFailed] = useState(false);
  const [shortcut, setShortcut] = useState('Ctrl K');

  function open() {
    setQuery('');
    dialog.current?.showModal();
    field.current?.focus();
    setFailed(false);
    import('@generated/signet-search/default/manual.json')
      .then((data) => setPages(data.default))
      .catch(() => setFailed(true));
  }

  useEffect(() => {
    if (/Mac|iPhone|iPad/.test(navigator.platform)) setShortcut('⌘ K');
    function key(event: KeyboardEvent) {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        open();
      }
    }
    window.addEventListener('keydown', key);
    return () => window.removeEventListener('keydown', key);
  }, []);

  const term = query.trim().toLowerCase();
  const words = term.split(/\s+/);
  const results = pages.filter(({ title, text }) =>
    words.every((word) => title.toLowerCase().includes(word) || text.includes(word)),
  );
  const rank = (p: Page) =>
    p.title.toLowerCase().includes(term) ? 2 : Number(p.text.includes(term));
  results.sort((a, b) => rank(b) - rank(a) || a.title.localeCompare(b.title));
  return (
    <>
      <button
        className="find-doc"
        type="button"
        onClick={open}
        aria-label={`Search ${shortcut}`}
        aria-keyshortcuts="Control+k Meta+k"
        aria-haspopup="dialog"
      >
        <svg
          width="18"
          height="18"
          viewBox="0 0 24 24"
          stroke="currentColor"
          strokeWidth="2"
          fill="none"
          aria-hidden="true"
        >
          <circle cx="10" cy="10" r="7" />
          <path d="M15 15l6 6" />
        </svg>
        <span>Search</span>
        <kbd aria-hidden="true">{shortcut}</kbd>
      </button>
      <dialog
        ref={dialog}
        className="doc-search"
        aria-label="Search documentation"
        onClick={(event) => {
          if (event.target === dialog.current) dialog.current.close();
        }}
      >
        <div>
          <div className="search-row">
            <input
              ref={field}
              type="search"
              aria-label="Search the manual"
              placeholder="Search the manual"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === 'ArrowDown') {
                  e.preventDefault();
                  const first = dialog.current?.querySelector('a');
                  if (e.key === 'Enter') first?.click();
                  else first?.focus();
                }
              }}
            />
            <button type="button" onClick={() => dialog.current?.close()}>
              Close
            </button>
          </div>
          <p role="status">
            {failed
              ? 'Couldn’t load search. Close and try again.'
              : !pages.length
                ? 'Loading…'
                : !results.length
                  ? 'No matches. Try a shorter term like grant or backup.'
                  : term
                    ? results.length + ' matching pages'
                    : 'All pages'}
          </p>
          <div className="search-results" key={term}>
            {results.map((page) => (
              <Link
                key={page.url}
                to={page.url}
                onClick={() => dialog.current?.close()}
                onKeyDown={(e) => {
                  if (!['ArrowUp', 'ArrowDown'].includes(e.key)) return;
                  e.preventDefault();
                  const node =
                    e.key === 'ArrowUp'
                      ? (e.currentTarget.previousElementSibling ?? field.current)
                      : e.currentTarget.nextElementSibling;
                  if (node instanceof HTMLElement) node.focus();
                }}
              >
                {page.title}
                <small>{page.url.split('/').filter(Boolean).slice(-2).join(' / ')}</small>
              </Link>
            ))}
          </div>
        </div>
      </dialog>
    </>
  );
}
