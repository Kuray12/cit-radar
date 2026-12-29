import { ReportView } from "@/components/reports/report-view";
import { Gate } from "@/components/shell/me";

export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  return <Gate perm="reports.read"><ReportView id={id} /></Gate>;
}
