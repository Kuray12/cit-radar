"use client";

import { Gate } from "@/components/shell/me";
import { SourceList } from "@/components/sources/source-list";

export default function Page() { return <Gate perm="sources.read"><SourceList /></Gate>; }
