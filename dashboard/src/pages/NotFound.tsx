import {EmptyState} from '@astryxdesign/core/EmptyState';
import {Button} from '@astryxdesign/core/Button';
import {Page} from '../components/Page';

export function NotFoundPage() {
  return (
    <Page title="Not found">
      <EmptyState title="There is no page here" description="The link may be out of date." actions={<Button label="Go to the overview" href="/" />} />
    </Page>
  );
}
