import { useState } from "react";
import { errorText } from "../lib/errors";
import { Button } from "./button";
import { Input } from "./input";

export function NicknameEditor({ label, nickname, disabled, onSave, onCancel }: {
  label: string;
  nickname?: string;
  disabled: boolean;
  onSave: (nickname: string) => void;
  onCancel: () => void;
}) {
  const [draft, setDraft] = useState(nickname ?? "");
  const [error, setError] = useState("");

  return <form className="nickname-editor" onSubmit={event => {
    event.preventDefault();
    if (disabled) return;
    try { onSave(draft); }
    catch (error) { setError(errorText(error)); }
  }}>
    <label>{label}<Input autoFocus value={draft} disabled={disabled} onChange={event => setDraft(event.target.value)} /></label>
    <p className="field-help">Clear the field to remove the nickname.</p>
    <div className="row">
      <Button type="submit" size="sm" disabled={disabled}>Save nickname</Button>
      <Button type="button" variant="outline" size="sm" onClick={onCancel}>Cancel</Button>
    </div>
    {error && <p role="alert" className="notice">{error}</p>}
  </form>;
}
