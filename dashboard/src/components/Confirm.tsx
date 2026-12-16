import {useState} from 'react';
import {AlertDialog} from '@astryxdesign/core/AlertDialog';
import {Button} from '@astryxdesign/core/Button';

interface Props {
  label: string;
  title: string;
  description: string;
  actionLabel?: string;
  variant?: 'primary' | 'secondary' | 'ghost' | 'destructive';
  size?: 'sm' | 'md';
  onConfirm: () => Promise<unknown>;
}

/** A button that asks before an action that cannot be undone from here. */
export function ConfirmButton({label, title, description, actionLabel, variant = 'secondary', size, onConfirm}: Props) {
  const [isOpen, setOpen] = useState(false);
  const [isBusy, setBusy] = useState(false);
  return (
    <>
      <Button label={label} variant={variant} size={size} onClick={() => setOpen(true)} />
      <AlertDialog
        isOpen={isOpen}
        onOpenChange={setOpen}
        title={title}
        description={description}
        actionLabel={actionLabel ?? label}
        actionVariant={variant === 'destructive' ? 'destructive' : 'primary'}
        isActionLoading={isBusy}
        onAction={async () => {
          setBusy(true);
          try {
            await onConfirm();
          } finally {
            setBusy(false);
            setOpen(false);
          }
        }}
      />
    </>
  );
}
