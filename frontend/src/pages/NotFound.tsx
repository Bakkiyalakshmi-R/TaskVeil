import { Link } from 'react-router-dom'
import { PageBody, PageHeader } from '../components/ui/PageHeader'

export function NotFound() {
  return (
    <>
      <PageHeader title="Page not found" subtitle="That route does not exist." />
      <PageBody><Link to="/" className="underline">Back to Overview</Link></PageBody>
    </>
  )
}
