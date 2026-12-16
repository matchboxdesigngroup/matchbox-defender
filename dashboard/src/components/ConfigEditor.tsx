import {useEffect, useState} from 'react';
import {VStack} from '@astryxdesign/core/VStack';
import {HStack} from '@astryxdesign/core/HStack';
import {Card} from '@astryxdesign/core/Card';
import {TextArea} from '@astryxdesign/core/TextArea';
import {TextInput} from '@astryxdesign/core/TextInput';
import {Button} from '@astryxdesign/core/Button';
import {Banner} from '@astryxdesign/core/Banner';
import {useToast} from '@astryxdesign/core/Toast';
import {api, ApiError} from '../api';

interface Props {
  /** POST target under /api/ui, e.g. /config or /agents/3/config. */
  path: string;
  text: string;
  onSaved: () => void;
}

/** defender.conf editor: the server validates with defender's own parser. */
export function ConfigEditor({path, text, onSaved}: Props) {
  const [value, setValue] = useState(text);
  const [comment, setComment] = useState('');
  const [errors, setErrors] = useState<string[]>([]);
  const [isBusy, setBusy] = useState(false);
  const showToast = useToast();

  // A reload after saving (or another admin's save) brings new text.
  useEffect(() => setValue(text), [text]);

  async function save() {
    setBusy(true);
    setErrors([]);
    try {
      const res = await api.post<{version: number; changed: boolean}>(path, {text: value, comment});
      showToast({body: res.changed ? `Saved as v${res.version}.` : 'No changes to save.'});
      if (res.changed) {
        setComment('');
        onSaved();
      }
    } catch (e) {
      if (e instanceof ApiError && Array.isArray(e.data.errors)) {
        setErrors(e.data.errors as string[]);
      } else {
        showToast({body: e instanceof ApiError ? e.message : 'Could not save.', type: 'error'});
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <VStack gap={3}>
        {errors.length > 0 && (
          <Banner status="error" title="Not saved: the config does not validate" collapsible={false}>
            <VStack gap={1}>
              {errors.map((err, i) => (
                <span key={i}>{err}</span>
              ))}
            </VStack>
          </Banner>
        )}
        <span className="md-mono">
          <TextArea label="defender.conf" value={value} onChange={setValue} rows={24} />
        </span>
        <HStack gap={3} align="end" wrap="wrap">
          <TextInput label="Comment" value={comment} onChange={v => setComment(v.slice(0, 500))} placeholder="why this change" width={420} isOptional />
          <Button label="Validate and save" variant="primary" isLoading={isBusy} onClick={() => void save()} isDisabled={value === text && !comment} />
        </HStack>
      </VStack>
    </Card>
  );
}
