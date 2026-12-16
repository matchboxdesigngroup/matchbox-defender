import {forwardRef, type AnchorHTMLAttributes} from 'react';
import {Link} from 'react-router';

type Props = AnchorHTMLAttributes<HTMLAnchorElement> & {href?: string};

// Astryx renders every link (Link, Button with href, TopNavItem) through this,
// so in-app paths navigate without a page load. Downloads (the CSV/NDJSON
// exports), new tabs and other origins stay plain anchors.
export const RouterLink = forwardRef<HTMLAnchorElement, Props>(function RouterLink(
  {href, download, target, ...rest},
  ref,
) {
  const internal =
    href !== undefined && href.startsWith('/') && !href.startsWith('//') &&
    !download && (!target || target === '_self') && !/^\/events\.(csv|ndjson)/.test(href);
  if (!internal) {
    return <a ref={ref} href={href} download={download} target={target} {...rest} />;
  }
  return <Link ref={ref} to={href} {...rest} />;
});
