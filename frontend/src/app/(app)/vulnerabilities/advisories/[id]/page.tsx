import { DetailView } from "@/components/intel/detail";
import { Gate } from "@/components/shell/me";

export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  return <Gate perm="intel.read"><DetailView module="advisories" ident={decodeURIComponent(id)} /></Gate>;
}
