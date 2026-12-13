import { Link } from 'react-router-dom'
import { Empty } from '../components/ui'

export default function NotFound() {
  return <div className="panel mt-10"><Empty title="Página não encontrada"><Link className="text-cyber underline" to="/">Voltar ao Command Center</Link></Empty></div>
}
