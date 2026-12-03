import type { ReactNode } from "react";

export interface PageBack {
  /** The page it goes back to: "All passwords". */
  label: string;
  /** A hash address ("#passwords"), or a function for pages that route in code. */
  href?: string;
  onClick?: () => void;
}

/**
 * The same header on every page: the section title, at most one live meta line ("Updated 5 min ago"),
 * actions on the right. No eyebrow above the title: the sidebar (and the phone top bar) say where you are.
 *
 * A page INSIDE a list (an item) gives `back`: the one "back to the list" button, always in the
 * same place, the top left, above the title. Its actions stay top right on the title row (their own row on a phone).
 * `title` can be left out when the page draws its own big title: the header is then just back + actions.
 */
export default function PageHead({ title, sub, actions, back }: { title?: ReactNode; sub?: ReactNode; actions?: ReactNode; back?: PageBack }) {
  const backButton = back ? (
    back.href !== undefined ? (
      <a className="btn page-back" href={back.href}>
        <BackChevron /> {back.label}
      </a>
    ) : (
      <button type="button" className="btn page-back" onClick={back.onClick}>
        <BackChevron /> {back.label}
      </button>
    )
  ) : null;
  // no title of its own: back on the left and the actions on the right share ONE row
  if (backButton && !title && !sub)
    return (
      <div className="page-head page-head-bar">
        <div className="page-backrow">{backButton}</div>
        {actions ? <div className="page-actions">{actions}</div> : null}
      </div>
    );
  return (
    <>
      {backButton ? <div className="page-backrow">{backButton}</div> : null}
      <div className="page-head">
        <div className="min-w-0">
          {title ? <h1 className="page-title">{title}</h1> : null}
          {sub ? <div className="page-sub">{sub}</div> : null}
        </div>
        {actions ? <div className="page-actions">{actions}</div> : null}
      </div>
    </>
  );
}

const BackChevron = () => (
  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
    <path d="M15 18l-6-6 6-6" />
  </svg>
);
