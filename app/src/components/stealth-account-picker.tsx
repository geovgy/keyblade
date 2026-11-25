import { useEffect, useId, useState, type KeyboardEvent } from "react";
import { ChevronDown } from "lucide-react";
import { stealthAccountName } from "../lib/stealth-accounts";
import type { SavedStealthAccount } from "../lib/storage";
import { Input } from "./input";

export function StealthAccountPicker({ accounts, value, disabled, onChange }: {
  accounts: SavedStealthAccount[];
  value: string;
  disabled: boolean;
  onChange: (address: string) => void;
}) {
  const id = useId();
  const [query, setQuery] = useState("");
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(-1);
  const search = value ? "" : query.trim().toLowerCase();
  const options = accounts.map((account, index) => ({
    address: account.aaAddress,
    name: stealthAccountName(index, account.nickname),
    defaultName: stealthAccountName(index),
  }));
  const matches = options.filter(option => [option.name, option.address, option.defaultName].some(value => value.toLowerCase().includes(search)));
  const selected = options.find(option => option.address.toLowerCase() === value.toLowerCase());
  const expanded = open && !disabled && options.length > 0;
  const activeId = expanded && matches[active] ? `${id}-option-${active}` : undefined;

  useEffect(() => {
    if (activeId) document.getElementById(activeId)?.scrollIntoView({ block: "nearest" });
  }, [activeId]);

  function close() {
    setOpen(false);
    setActive(-1);
  }

  function select(address: string) {
    onChange(address);
    setQuery("");
    close();
  }

  function handleBlur() {
    const exact = expanded && search ? matches.filter(option =>
      [option.name, option.address, option.defaultName].some(value => value.toLowerCase() === search),
    ) : [];
    if (exact.length === 1) select(exact[0].address);
    else close();
  }

  function handleKey(event: KeyboardEvent<HTMLInputElement>) {
    if (event.key === "Escape" && expanded) {
      event.preventDefault();
      close();
    } else if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      setOpen(true);
      if (matches.length) {
        setActive(event.key === "ArrowDown" ? Math.min(active + 1, matches.length - 1) :
          active < 0 ? matches.length - 1 : Math.max(active - 1, 0));
      }
    } else if (event.key === "Enter" && expanded) {
      const option = matches[active] ?? (matches.length === 1 ? matches[0] : undefined);
      if (option) {
        event.preventDefault();
        select(option.address);
      }
    }
  }

  return <div className="stealth-account-picker">
    <label htmlFor={id}>Stealth account address</label>
    <div className="stealth-account-search">
      <Input id={id} role="combobox" aria-autocomplete="list" aria-expanded={expanded} aria-controls={`${id}-list`} aria-activedescendant={activeId} aria-describedby={`${id}-help`}
        value={value || query} placeholder="Search by name or address" autoComplete="off" spellCheck={false} disabled={disabled || !options.length}
        onFocus={() => setOpen(true)} onClick={() => setOpen(true)} onBlur={handleBlur} onKeyDown={handleKey} onChange={event => {
          if (value) onChange("");
          setQuery(event.target.value);
          setOpen(true);
          setActive(-1);
        }} />
      <ChevronDown size={15} aria-hidden="true" />
      <div className="stealth-account-options" hidden={!expanded}>
        <ul id={`${id}-list`} role="listbox" aria-label="Saved stealth accounts">
          {matches.map((option, index) => <li key={option.address} id={`${id}-option-${index}`} role="option" aria-selected={index === active}
            onMouseDown={event => event.preventDefault()} onClick={() => select(option.address)}>
            <strong>{option.name}</strong><code>{option.address}</code>
          </li>)}
        </ul>
        {!matches.length && <p role="status" className="field-help">No matching accounts.</p>}
      </div>
    </div>
    <span id={`${id}-help`} className="field-help">{selected?.name ?? (value ? "Current permission address" : options.length ? "Choose one of this keystore’s saved stealth accounts." : "Create a stealth account on the Accounts page to set this permission.")}</span>
  </div>;
}
