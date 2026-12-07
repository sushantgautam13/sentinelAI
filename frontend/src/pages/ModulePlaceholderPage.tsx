import { Badge } from "../components/ui/Badge";
import { Card, CardHeader } from "../components/ui/Card";
import { EmptyState } from "../components/ui/StatusStates";

interface ModulePlaceholderPageProps {
  title: string;
  description: string;
  targetPhase: string;
}

export function ModulePlaceholderPage({
  title,
  description,
  targetPhase,
}: ModulePlaceholderPageProps) {
  return (
    <Card>
      <CardHeader
        title={title}
        subtitle={description}
        action={<Badge tone="amber">{targetPhase}</Badge>}
      />
      <div className="p-5">
        <EmptyState
          title={`${title} — Scheduled for ${targetPhase}`}
          description="This module's backend engine and database integration will be implemented in the upcoming phase. No simulated or hardcoded data is displayed."
        />
      </div>
    </Card>
  );
}
