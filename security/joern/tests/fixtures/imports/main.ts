import { sink as consume } from "./target.js";
import { hidden } from "./target.js";
import { sink as ambiguous } from "./twin.js";
import { missing } from "./absent.js";

export function entry(value: string) { return consume(value); }
export function notExported(value: string) { return hidden(value); }
export function collision(value: string) { return ambiguous(value); }
export function absent(value: string) { return missing(value); }
